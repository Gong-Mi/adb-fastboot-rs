//! Host-side Fastboot format. No formatter ever receives a device pathname.
use super::{
    format_sending_action, format_sending_sparse_action, format_writing_action, getvar_value,
    require_terminal_okay, status_epilog_okay, status_prolog, try_getvar_value,
};
use fastboot_protocol::{FastbootResponse, FastbootTransport, SlotSelection, SparseFile};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const BLOCK: u64 = 4096;
// Bound encoded bytes, not the logical filesystem span. The existing sparse
// parser and resparser keep RAW chunks in memory. Never expand the raw image.
const MAX_ENCODED: u64 = 64 * 1024 * 1024;
const MKFS_TIMEOUT: Duration = Duration::from_secs(180);

// Keep the profile independent of the user's host e2fsprogs configuration.
// These are the Android platform-tools ext4 defaults and size profiles.
const EXT4_PROFILE: &str = "\
[defaults]
    base_features = sparse_super,large_file,filetype,dir_index,ext_attr
    default_mntopts = acl,user_xattr
    enable_periodic_fsck = 0
    blocksize = 4096
    inode_size = 256
    inode_ratio = 16384
    reserved_ratio = 1.0
[fs_types]
    ext4 = {
        features = has_journal,extent,huge_file,dir_nlink,extra_isize,uninit_bg
        inode_size = 256
    }
    small = {
        blocksize = 1024
        inode_size = 128
        inode_ratio = 4096
    }
    floppy = {
        blocksize = 1024
        inode_size = 128
        inode_ratio = 8192
    }
    big = {
        inode_ratio = 32768
    }
    huge = {
        inode_ratio = 65536
    }
";

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FsType {
    Ext4,
    F2fs,
}

impl FsType {
    fn parse(value: &str) -> Result<Self> {
        match value {
            "ext4" => Ok(Self::Ext4),
            "f2fs" => Ok(Self::F2fs),
            _ => Err(
                format!("unsupported format filesystem {value:?}; expected ext4 or f2fs").into(),
            ),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Ext4 => "ext4",
            Self::F2fs => "f2fs",
        }
    }

    fn helper_names(self) -> &'static [&'static str] {
        match self {
            Self::Ext4 => &["mke2fs.android", "mke2fs"],
            Self::F2fs => &["make_f2fs"],
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct FsOptions {
    casefold: bool,
    projid: bool,
    compress: bool,
}

impl FsOptions {
    fn parse(value: Option<&str>) -> Result<Self> {
        let mut options = Self::default();
        if let Some(value) = value {
            for option in value.split(',') {
                let enabled = match option {
                    "casefold" => &mut options.casefold,
                    "projid" => &mut options.projid,
                    "compress" => &mut options.compress,
                    _ => return Err(format!("unsupported --fs-options value {option:?}").into()),
                };
                if std::mem::replace(enabled, true) {
                    return Err(format!("duplicate --fs-options value {option:?}").into());
                }
            }
        }
        Ok(options)
    }

    fn check(self, fs: FsType) -> Result<()> {
        if self.compress && fs == FsType::Ext4 {
            return Err("format: --fs-options=compress requires f2fs".into());
        }
        Ok(())
    }
}

#[derive(Debug)]
pub(super) struct Request<'a> {
    partition: &'a str,
    slot: &'a SlotSelection,
    fs: Option<FsType>,
    size: Option<u64>,
    options: FsOptions,
}

impl<'a> Request<'a> {
    pub(super) fn new(
        partition: &'a str,
        slot: &'a SlotSelection,
        colon_options: Option<&str>,
        type_flag: Option<&str>,
        size_flag: Option<&str>,
        options: Option<&str>,
    ) -> Result<Self> {
        if partition.is_empty()
            || partition.len() > 128
            || !partition
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
        {
            return Err(format!("invalid format partition {partition:?}").into());
        }
        if matches!(slot, SlotSelection::All | SlotSelection::Other) {
            return Err("format supports exactly one partition slot".into());
        }
        if let (Some(suffix), SlotSelection::Named(name)) = (literal_slot(partition), slot) {
            if suffix != name {
                return Err(
                    format!("format partition {partition} conflicts with --slot={name}").into(),
                );
            }
        }
        let (kind, size) = match colon_options {
            Some(text) => {
                let (kind, size) = text.split_once(':').unwrap_or((text, ""));
                if size.contains(':') || type_flag.is_some() || size_flag.is_some() {
                    return Err(
                        "use format[:TYPE[:SIZE]] or --partition-type/--partition-size, not both"
                            .into(),
                    );
                }
                (
                    (!kind.is_empty()).then_some(kind),
                    (!size.is_empty()).then_some(size),
                )
            }
            None => (type_flag, size_flag),
        };
        let fs = kind.map(FsType::parse).transpose()?;
        let size = size
            .map(|raw| format_size(raw, "format size override"))
            .transpose()?;
        let options = FsOptions::parse(options)?;
        if let Some(fs) = fs {
            options.check(fs)?;
        }
        Ok(Self {
            partition,
            slot,
            fs,
            size,
            options,
        })
    }
}

fn literal_slot(name: &str) -> Option<&str> {
    let (base, suffix) = name.rsplit_once('_')?;
    (!base.is_empty() && suffix.len() == 1 && suffix.as_bytes()[0].is_ascii_lowercase())
        .then_some(suffix)
}

fn target(transport: &mut super::FastbootConnection, request: &Request<'_>) -> Result<String> {
    let name = request.partition;
    // A literal suffix is an explicit target; never re-suffix or re-route it.
    if literal_slot(name).is_some() {
        return Ok(name.to_owned());
    }
    let has_slot = try_getvar_value(transport, &format!("has-slot:{name}"))?;
    match has_slot.as_deref().map(str::trim).unwrap_or("no") {
        "no" if matches!(request.slot, SlotSelection::Current) => Ok(name.to_owned()),
        "no" => Err(format!("format partition {name} does not support slots").into()),
        "yes" => {
            let slot = match request.slot {
                SlotSelection::Named(value) => value.to_owned(),
                _ => {
                    let reply = getvar_value(transport, "current-slot")?;
                    let reply = reply.trim();
                    let value = reply.strip_prefix('_').unwrap_or(reply);
                    if !matches!(
                        SlotSelection::parse(Some(value)),
                        Ok(SlotSelection::Named(_))
                    ) {
                        return Err(format!("invalid current-slot for format: {reply:?}").into());
                    }
                    value.to_owned()
                }
            };
            Ok(format!("{name}_{slot}"))
        }
        value => Err(format!("invalid has-slot:{name} value for format: {value:?}").into()),
    }
}

// AOSP fb_fix_numeric_var: bare values from Fastboot are hexadecimal, not
// decimal. Use u64 independently of the host's pointer width.
fn hex(raw: &str, field: &str) -> Result<u64> {
    let text = raw.trim();
    let digits = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("invalid {field}: {raw:?} (expected hexadecimal)").into());
    }
    u64::from_str_radix(digits, 16)
        .map_err(|_| format!("invalid {field}: {raw:?} (out of range)").into())
}

fn format_size(raw: &str, field: &str) -> Result<u64> {
    let size = hex(raw, field)?;
    if size < BLOCK || size % BLOCK != 0 || size / BLOCK > u64::from(u32::MAX) {
        return Err(format!("invalid {field}: {size} bytes; require positive 4096-byte blocks fitting Android sparse").into());
    }
    Ok(size)
}

fn optional_hex(transport: &mut impl FastbootTransport, var: &str) -> Result<Option<u64>> {
    match try_getvar_value(transport, var)? {
        Some(value) if !value.trim().is_empty() => Ok(Some(hex(&value, var)?).filter(|&n| n != 0)),
        _ => Ok(None),
    }
}

fn block_size(transport: &mut impl FastbootTransport, var: &str) -> Result<Option<u64>> {
    let size = optional_hex(transport, var)?;
    if size.is_some_and(|n| !n.is_power_of_two() || u32::try_from(n).is_err()) {
        return Err(format!("invalid {var}: expected a 32-bit power of two").into());
    }
    Ok(size)
}

struct FormatDir(PathBuf);

impl FormatDir {
    fn new() -> io::Result<Self> {
        let root = std::env::temp_dir().canonicalize()?;
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let mut builder = DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        for suffix in 0..64 {
            let path = root.join(format!(
                "fastboot-format-{}-{nonce:x}-{suffix}",
                std::process::id()
            ));
            match builder.create(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not reserve a private format directory",
        ))
    }

    fn create(&self, name: &str) -> io::Result<(PathBuf, File)> {
        let path = self.0.join(name);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        Ok((path.clone(), opts.open(path)?))
    }
}

impl Drop for FormatDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn helper(fs: FsType) -> Result<PathBuf> {
    let dirs = if let Some(dir) = std::env::var_os("FASTBOOT_FS_TOOLS") {
        let dir = PathBuf::from(dir);
        if !dir.is_absolute() || !dir.is_dir() {
            return Err("FASTBOOT_FS_TOOLS must name an absolute directory of trusted Android filesystem tools".into());
        }
        vec![dir]
    } else {
        let exe = std::env::current_exe()?;
        let mut dirs = exe
            .parent()
            .into_iter()
            .map(Path::to_path_buf)
            .collect::<Vec<_>>();
        if let Some(path) = std::env::var_os("PATH") {
            dirs.extend(std::env::split_paths(&path).filter(|p| p.is_absolute()));
        }
        dirs
    };
    // Prefer the Android variant to a stock mke2fs on the same PATH.
    for name in fs.helper_names() {
        for dir in &dirs {
            let path = dir.join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
            if path.is_file() {
                return Ok(path.canonicalize()?);
            }
        }
    }
    Err(format!(
        "no Android {} formatter found ({}); set FASTBOOT_FS_TOOLS to a trusted tool directory",
        fs.name(),
        fs.helper_names().join(" or ")
    )
    .into())
}

fn run_helper(command: &mut Command) -> Result<()> {
    let program = command.get_program().to_string_lossy().into_owned();
    // No shell and no stdin. Inherit the console instead of buffering in a
    // pipe that could fill up while the parent waits for completion.
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|err| format!("cannot start Android formatter {program}: {err}"))?;
    let deadline = Instant::now() + MKFS_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return Ok(()),
            Ok(Some(status)) => {
                return Err(format!("Android formatter {program} failed: {status}").into())
            }
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            other => {
                let _ = child.kill();
                let _ = child.wait();
                return match other {
                    Err(err) => {
                        Err(format!("waiting for Android formatter {program}: {err}").into())
                    }
                    _ => Err(format!("Android formatter {program} timed out").into()),
                };
            }
        }
    }
}

fn load_image(path: &Path, size: u64, fs: FsType) -> Result<(SparseFile, Vec<u8>)> {
    let mut open = OpenOptions::new();
    open.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    if !fs::symlink_metadata(path)?.is_file() {
        return Err("Android formatter did not leave a regular image file".into());
    }
    let mut file = open.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > MAX_ENCODED {
        return Err(
            format!("Android formatter image must be 1..={MAX_ENCODED} encoded bytes").into(),
        );
    }
    let mut bytes = Vec::new();
    file.by_ref()
        .take(MAX_ENCODED + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 != metadata.len() {
        return Err("Android formatter image changed while reading".into());
    }
    let sparse = SparseFile::from_bytes(&bytes)
        .map_err(|err| format!("Android formatter did not return a valid sparse image: {err}"))?;
    if sparse.header.blk_sz != BLOCK as u32 || u64::from(sparse.header.total_blks) * BLOCK != size {
        return Err(
            "Android formatter sparse image geometry does not match the requested size".into(),
        );
    }
    // Validate the expected filesystem at its real logical superblock offset
    // without allocating or expanding the full formatted partition.
    let (offset, magic): (usize, &[u8]) = match fs {
        FsType::Ext4 => (1024 + 0x38, &[0x53, 0xef]),
        FsType::F2fs => (1024, &[0x10, 0x20, 0xf5, 0xf2]),
    };
    let first = sparse
        .chunks
        .first()
        .ok_or("Android formatter produced no sparse chunks")?;
    // Both Android generators write the first 4096-byte block as RAW.
    if first.chunk_type != fastboot_protocol::CHUNK_TYPE_RAW
        || first.payload.get(offset..offset + magic.len()) != Some(magic)
    {
        return Err(format!(
            "Android formatter did not produce the expected {} superblock",
            fs.name()
        )
        .into());
    }
    // SparseFile parses the declared chunk sequence, not an appended tail.
    // Real Android companions use the v1 fixed headers; reject extra bytes.
    if sparse.header.file_hdr_sz != 28
        || sparse.header.chunk_hdr_sz != 12
        || sparse.total_size() != bytes.len()
    {
        return Err(
            "Android formatter sparse image has unexpected header size or trailing bytes".into(),
        );
    }
    Ok((sparse, bytes))
}

fn generate(
    fs: FsType,
    size: u64,
    erase: Option<u64>,
    logical: Option<u64>,
    opts: FsOptions,
) -> Result<(SparseFile, Vec<u8>)> {
    let program = helper(fs)?;
    let dir = FormatDir::new()?;
    let (image, file) = dir.create("format.img")?;
    drop(file);
    let mut command = Command::new(program);
    command.current_dir(&dir.0);
    match fs {
        FsType::Ext4 => {
            use std::io::Write;
            let (config, mut file) = dir.create("mke2fs.conf")?;
            file.write_all(EXT4_PROFILE.as_bytes())?;
            drop(file);
            let mut extended = "android_sparse".to_owned();
            if let (Some(erase), Some(logical)) = (erase, logical) {
                let stride = (logical / BLOCK).max(2);
                let stripe = (erase / BLOCK).max(stride);
                extended.push_str(&format!(",stride={stride},stripe-width={stripe}"));
            }
            if opts.casefold {
                extended.push_str(",encoding=utf8");
            }
            command.env("MKE2FS_CONFIG", config);
            command.args([
                "-t",
                "ext4",
                "-b",
                "4096",
                "-E",
                &extended,
                "-O",
                "uninit_bg",
            ]);
            if opts.projid {
                command.args(["-I", "512"]);
            }
            if opts.casefold {
                command.args(["-O", "casefold"]);
            }
            command.arg(&image).arg((size / BLOCK).to_string());
        }
        FsType::F2fs => {
            command
                .arg("-S")
                .arg(size.to_string())
                .args(["-g", "android"]);
            if opts.projid {
                command.args(["-O", "project_quota,extra_attr"]);
            }
            if opts.casefold {
                command.args(["-O", "casefold", "-C", "utf8"]);
            }
            if opts.compress {
                command.args(["-O", "compression,extra_attr"]);
            }
            command.arg(&image);
        }
    }
    run_helper(&mut command)?;
    load_image(&image, size, fs)
}

fn write_image(
    transport: &mut impl FastbootTransport,
    partition: &str,
    action: &str,
    image: &[u8],
) -> Result<()> {
    let bytes = u32::try_from(image.len())?;
    let timer = status_prolog(action);
    let operation = (|| -> Result<()> {
        transport.send_cmd(&fastboot_protocol::download(bytes))?;
        match transport.recv_response()? {
            FastbootResponse::Data(accepted) if accepted == bytes => {}
            FastbootResponse::Fail(reason) => {
                return Err(format!("format download rejected: {reason}").into())
            }
            response => {
                return Err(format!(
                    "format download expected DATA for {bytes} bytes, got {response:?}"
                )
                .into())
            }
        }
        // Keep FB01 frames well below the transport's frame limit and the
        // current usbfs backend's write loop has a separate bulk cap.
        for chunk in image.chunks(1024 * 1024) {
            transport.write_all(chunk)?;
        }
        transport.flush()?;
        require_terminal_okay(&transport.recv_response()?)?;
        Ok(())
    })();
    if let Err(error) = operation {
        eprintln!("FAILED ({error})");
        return Err(error);
    }
    status_epilog_okay(timer);
    let timer = status_prolog(&format_writing_action(partition));
    let result = transport
        .send_cmd(&fastboot_protocol::flash(partition))
        .and_then(|_| transport.recv_response())
        .map_err(|error| -> Box<dyn std::error::Error> { error.into() })
        .and_then(|response| require_terminal_okay(&response));
    if let Err(error) = result {
        eprintln!("FAILED ({error})");
        return Err(error);
    }
    status_epilog_okay(timer);
    Ok(())
}

pub(super) fn run(transport: &mut super::FastbootConnection, request: Request<'_>) -> Result<()> {
    let partition = target(transport, &request)?;
    let reported = getvar_value(transport, &format!("partition-type:{partition}"))?;
    let fs = match request.fs {
        Some(fs) => {
            if fs.name() != reported.trim() {
                eprintln!(
                    "Warning: {partition} type is {}, but {} was requested for formatting.",
                    reported.trim(),
                    fs.name()
                );
            }
            fs
        }
        None => FsType::parse(reported.trim())?,
    };
    request.options.check(fs)?;
    let capacity = getvar_value(transport, &format!("partition-size:{partition}"))?;
    let capacity = format_size(&capacity, "partition-size")?;
    let size = request.size.unwrap_or(capacity);
    if size > capacity {
        return Err(format!(
            "format size {size} exceeds partition-size {capacity} for {partition}"
        )
        .into());
    }
    if size != capacity {
        eprintln!("Warning: {partition} size is {capacity:#x}, but {size:#x} was requested for formatting.");
    }
    let erase = block_size(transport, "erase-block-size")?;
    let logical = block_size(transport, "logical-block-size")?;
    // Freeze every prerequisite, including the limit and all split geometry,
    // before the first download. A failed preflight never erases the device.
    let limit = optional_hex(transport, "max-download-size")?
        .unwrap_or(u64::from(u32::MAX))
        .min(u64::from(u32::MAX)) as usize;
    let (image, encoded) = generate(fs, size, erase, logical, request.options)?;
    if encoded.len() <= limit {
        return write_image(
            transport,
            &partition,
            &format_sending_action(&partition, encoded.len()),
            &encoded,
        );
    }
    drop(encoded);
    let splits = image
        .split(limit)
        .map_err(|error| format!("cannot split format image: {error}"))?;
    drop(image);
    let count = splits.len();
    for (i, part) in splits.into_iter().enumerate() {
        let encoded = part.encode();
        write_image(
            transport,
            &partition,
            &format_sending_sparse_action(&partition, i + 1, count, encoded.len()),
            &encoded,
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_numbers_are_hex_and_require_exact_sparse_geometry() {
        assert_eq!(format_size(" 4000000 ", "size").unwrap(), 64 * 1024 * 1024);
        for raw in [
            "0",
            "0xFFF",
            "+1000",
            "-1000",
            "0x1001",
            "0x100000000000",
            "0x",
            "512MB",
        ] {
            assert!(format_size(raw, "size").is_err(), "{raw:?}");
        }
    }

    #[test]
    fn format_options_cannot_conflict_or_disappear() {
        let slot = SlotSelection::Named("b".into());
        let ok = Request::new(
            "userdata_b",
            &slot,
            Some("f2fs:8000000"),
            None,
            None,
            Some("casefold,compress"),
        )
        .unwrap();
        assert_eq!(ok.size, Some(128 * 1024 * 1024));
        assert_eq!(ok.fs, Some(FsType::F2fs));
        assert!(Request::new("userdata_a", &slot, None, None, None, None).is_err());
        assert!(Request::new(
            "userdata",
            &slot,
            Some("ext4:4000000"),
            Some("ext4"),
            None,
            None
        )
        .is_err());
        assert!(Request::new(
            "userdata",
            &slot,
            None,
            Some("ext4"),
            None,
            Some("compress")
        )
        .is_err());
        assert!(Request::new(
            "userdata",
            &slot,
            Some("ext4:4000000:more"),
            None,
            None,
            None
        )
        .is_err());
        assert!(Request::new(
            "userdata",
            &slot,
            None,
            None,
            None,
            Some("casefold,casefold")
        )
        .is_err());
    }
}
