//! Sync v2 transfer after binding a device and negotiating its capabilities.
//!
//! AOSP `file_sync_client.cpp` SendLargeFile/sync_recv_v2: the transport ACK
//! is not the SYNC result. Each DATA record is bounded independently; the
//! transaction ends at SEND's status reply or RECV's DONE.

use super::zstd_stream;
use super::{read_pull_response, set_time_and_mode, DirectSyncReader, FileStat, MAX_CHUNK};
use adb_protocol::{
    build_recv_v2_req, build_send_v2_req, build_sync_data_chunk, build_sync_done, SYNC_DATA,
    SYNC_DONE, SYNC_FAIL, SYNC_FLAG_NONE, SYNC_FLAG_ZSTD, SYNC_OKAY,
};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Cursor, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Codec {
    Plain,
    Zstd,
}

impl Codec {
    fn flag(self) -> u32 {
        match self {
            Self::Plain => SYNC_FLAG_NONE,
            Self::Zstd => SYNC_FLAG_ZSTD,
        }
    }
}

pub(super) trait SyncChannel: Read {
    fn send_record(&mut self, record: &[u8]) -> io::Result<()>;
    fn has_pending(&mut self) -> io::Result<bool>;
}

impl SyncChannel for DirectSyncReader<'_> {
    fn send_record(&mut self, record: &[u8]) -> io::Result<()> {
        self.send_request(record)
    }

    fn has_pending(&mut self) -> io::Result<bool> {
        Ok(self.position < self.pending.len())
    }
}

fn check_push_status(reader: &mut dyn SyncChannel) -> Result<()> {
    // A transport acknowledgement is not an application-level SYNC result.
    // Do not send any more DATA or DONE once a SYNC refusal is pending.
    if reader.has_pending()? {
        let (header, payload) = read_pull_response(reader)?;
        if header.id == SYNC_FAIL {
            return Err(format!(
                "Sync FAIL during push: {}",
                String::from_utf8_lossy(&payload)
            )
            .into());
        }
        return Err("Unexpected SYNC response before SND2 DONE".into());
    }
    Ok(())
}

fn send_before_done(reader: &mut dyn SyncChannel, record: &[u8]) -> Result<()> {
    check_push_status(reader)?;
    reader.send_record(record)?;
    check_push_status(reader)
}

struct DataWriter<'a> {
    channel: &'a mut dyn SyncChannel,
    record: Vec<u8>,
}

impl Write for DataWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        for block in bytes.chunks(MAX_CHUNK) {
            self.record.clear();
            build_sync_data_chunk(block, &mut self.record).map_err(io::Error::other)?;
            send_before_done(self.channel, &self.record)
                .map_err(|error| io::Error::other(error.to_string()))?;
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(super) fn push(
    reader: &mut dyn SyncChannel,
    local: &Path,
    remote: &str,
    mode: u32,
    mtime: u32,
    codec: Codec,
) -> Result<()> {
    let mut file = File::open(local)?;
    println!(
        "[adb-rs] Pushing '{}' -> '{}' ({} bytes)",
        local.display(),
        remote,
        file.metadata()?.len()
    );

    let mut record = Vec::new();
    build_send_v2_req(remote, mode, codec.flag(), &mut record)?;
    send_before_done(reader, &record)?;

    let mut writer = DataWriter {
        channel: reader,
        record: Vec::with_capacity(MAX_CHUNK + 8),
    };
    match codec {
        Codec::Plain => {
            io::copy(&mut file, &mut writer)?;
        }
        Codec::Zstd => zstd_stream::encode(&mut file, &mut writer)?,
    }

    record.clear();
    build_sync_done(mtime, &mut record)?;
    check_push_status(reader)?;
    reader.send_record(&record)?;
    let (status, payload) = read_pull_response(reader)?;
    match status.id {
        SYNC_OKAY if !reader.has_pending()? => Ok(()),
        SYNC_FAIL => Err(format!(
            "Sync FAIL during push: {}",
            String::from_utf8_lossy(&payload)
        )
        .into()),
        _ => Err("Invalid SYNC status after SND2 DONE (expected OKAY or FAIL)".into()),
    }
}

// Keep partial data off the destination, in an owned private directory on
// the same filesystem. Only the final rename publishes a successful pull.
struct StagingDir(PathBuf);

impl StagingDir {
    fn new(destination: &Path) -> io::Result<Self> {
        let parent = destination
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        static NEXT: AtomicU64 = AtomicU64::new(0);
        for _ in 0..64 {
            let name = format!(
                ".adb-sync-v2-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            );
            let path = parent.join(name);
            match DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "cannot allocate a private SYNC download directory",
        ))
    }

    fn file_path(&self) -> PathBuf {
        self.0.join("payload")
    }
}

impl Drop for StagingDir {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.file_path());
        let _ = fs::remove_dir(&self.0);
    }
}

// The codec reads a continuous stream of DATA bodies, independent of both
// ADB and SYNC chunk boundaries. SYNC FAIL is an error, not codec EOF.
struct PullData<'a> {
    channel: &'a mut dyn SyncChannel,
    block: Cursor<Vec<u8>>,
    done: bool,
}

impl Read for PullData<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.done || buf.is_empty() {
            return Ok(0);
        }
        let buffered = self.block.read(buf)?;
        if buffered != 0 {
            return Ok(buffered);
        }
        let (header, payload) = read_pull_response(self.channel)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
        match header.id {
            SYNC_DATA if !payload.is_empty() => {
                self.block = Cursor::new(payload);
                self.block.read(buf)
            }
            SYNC_DONE if !self.channel.has_pending()? => {
                self.done = true;
                Ok(0)
            }
            SYNC_FAIL => Err(io::Error::other(format!(
                "Sync FAIL during pull: {}",
                String::from_utf8_lossy(&payload)
            ))),
            SYNC_DATA => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "empty RCV2 DATA",
            )),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid RCV2 terminal response (expected DONE)",
            )),
        }
    }
}

pub(super) fn pull(
    reader: &mut dyn SyncChannel,
    remote: &str,
    destination: &Path,
    attrs: Option<FileStat>,
    codec: Codec,
) -> Result<u64> {
    let mut request = Vec::new();
    build_recv_v2_req(remote, codec.flag(), &mut request)?;
    // Keep each received block bounded without accumulating a whole file.
    let stage = StagingDir::new(destination)?;
    let temporary = stage.file_path();
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&temporary)?;
    reader.send_record(&request)?;
    let mut source = PullData {
        channel: reader,
        block: Cursor::new(Vec::new()),
        done: false,
    };
    let written = match codec {
        Codec::Plain => io::copy(&mut source, &mut file)?,
        Codec::Zstd => {
            let result = zstd_stream::decode(&mut source, &mut file);
            if source.done && result.is_err() {
                return Err("SYNC DONE with an incomplete Zstd frame".into());
            }
            let written = result?;
            if source.read(&mut [0; 1])? != 0 {
                return Err("data after the end of the Zstd frame".into());
            }
            written
        }
    };
    drop(file);
    if let Some(attrs) = attrs {
        set_time_and_mode(&temporary, attrs.mtime, attrs.mode)?;
    }
    fs::rename(&temporary, destination)?;
    Ok(written)
}
