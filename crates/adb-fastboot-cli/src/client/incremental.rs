//! Incremental ADB installation (adb install --incremental).
//!
//! AOSP sources: `client/adb_install.cpp`, `client/incremental.cpp`,
//! `client/incremental_utils.cpp`, and `client/incremental_server.cpp`.
//!
//! Handles:
//! - Incremental APK installation using the Incremental File System (IncFS)
//! - Splits APK into chunks and streams them on-demand
//! - Reduces install time for large APKs by allowing apps to start before
//!   the full APK is transferred
//!
//! Current status: the full AOSP pipeline is implemented for explicit
//! `adb install --incremental` and the incremental-by-default path — v4
//! signature database, `abb_exec` service, unsigned streams, and the
//! serving process (inc-pump + inc-server for raw-socket transports; a
//! fork-continue server child for userspace-TLS transports). Remaining gaps:
//! incremental paths for `install-multi-package`, and `--fastdeploy` (an
//! independent APK-patching subsystem).

mod incremental_server;
mod incremental_utils;
mod pump;

#[allow(unused_imports)]
pub use incremental_server::{
    serve, IncrementalServer, RequestCommand, ResponseHeader, SendResult, ServerFile,
};

#[allow(unused_imports)]
pub use pump::run as run_pump;

#[allow(unused_imports)]
pub use incremental_utils::{
    encode_signature, read_id_sig_headers, read_signature, requires_v4_signature,
    skip_id_sig_headers, validate_signature, verity_tree_blocks_for_file, verity_tree_size_for_file,
};

use std::io::Read;
use std::path::Path;

use adb_protocol::Transport;

/// Advisory kernel-state probe only: a visible `/proc/fs/incfs` entry does not
/// establish that AOSP incremental installation is usable. AOSP additionally
/// requires the `abb_exec` path, v4 signature validation, a database and the
/// incremental server; this helper must not be used to select an install mode.
pub fn incfs_mountpoint_visible(transport: &mut dyn Transport) -> Result<bool, Box<dyn std::error::Error>> {
    use super::protocol::open_service;
    use adb_protocol::AdbMessageHeader;
    use adb_protocol::A_CLSE;
    use adb_protocol::A_OKAY;
    use adb_protocol::A_WRTE;

    // Check if /proc/fs/incfs exists on the device
    let dest = "shell,v2,raw:ls /proc/fs/incfs 2>/dev/null".to_string();
    let (local_id, _remote_id) = match open_service(transport, &dest, 1) {
        Ok(r) => r,
        Err(_) => return Ok(false),
    };

    let mut output = Vec::new();
    loop {
        let (hdr, payload) = match transport.recv_message() {
            Ok(msg) => msg,
            Err(_) => break,
        };
        match hdr.command {
            A_CLSE => {
                let ack = AdbMessageHeader::new(A_CLSE, local_id, hdr.arg0, &[]);
                let _ = transport.send_message(&ack, &[]);
                break;
            }
            A_WRTE => {
                let ack = AdbMessageHeader::new(A_OKAY, local_id, hdr.arg0, &[]);
                let _ = transport.send_message(&ack, &[]);
                output.extend_from_slice(&payload);
            }
            _ => {}
        }
    }

    let stdout = String::from_utf8_lossy(&output);
    Ok(stdout.contains("incfs") || stdout.contains("incremental"))
}

/// The background processes serving an incremental install.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IncServerProcesses {
    /// The `inc-pump` bridge (raw-socket transports only; the fork-continue
    /// path has none).
    pub pump: Option<libc::pid_t>,
    /// The serving process (inc-server, or the fork-continue server child).
    pub server: libc::pid_t,
}

/// AOSP `install` (incremental.cpp:436-467): the full incremental install
/// pipeline — build the database, open the `abb_exec` service with it, send
/// unsigned files, then spawn the pump + inc-server pair and wait for `pm`'s
/// verdict. On success the pair keeps running (and may outlive this
/// process); their pids are returned.
///
/// `silent` selects the signature policy exactly like AOSP: a silent
/// (fastdeploy) run uses `Normal`, an explicit `--incremental` request uses
/// `AllowMissingSignatures` (incremental.cpp:452-457).
pub fn install(
    transport: &mut dyn Transport,
    files: &[&Path],
    passthrough_args: &[String],
    silent: bool,
    executor: &str,
) -> Result<IncServerProcesses, String> {
    let check_policy = if silent {
        CheckPolicy::Normal
    } else {
        CheckPolicy::AllowMissingSignatures
    };
    let database = build_database(files, check_policy)?;
    let (local_id, remote_id) =
        connect_incremental(transport, &database, passthrough_args).map_err(|e| e.to_string())?;
    send_unsigned_files(transport, local_id, remote_id, &database).map_err(|e| e.to_string())?;
    start_inc_server(executor, transport, local_id, remote_id, &database)
}

/// Spawn the `inc-pump` bridge (which inherits the transport socket) and hand
/// its channel end to the AOSP-shaped inc-server launcher, then block until
/// `pm` reports Success/Failure.
///
/// AOSP (`start_inc_server_and_stream_signed_files`, incremental.cpp:363-434)
/// has one process because its connection fd is a plain byte channel already;
/// this port's transports frame A_WRTE in userspace, so a pump process
/// translates between the framed socket and the plain channel the inc-server
/// serves on.
fn start_inc_server(
    executor: &str,
    transport: &mut dyn Transport,
    local_id: u32,
    remote_id: u32,
    database: &[IsDatabaseEntry],
) -> Result<IncServerProcesses, String> {
    use crate::server::sysdeps_unix::{adb_close, adb_launch_process, adb_socketpair, close_on_exec};

    // Test/ops override: force the fork-continue transport-serve path even on
    // raw-socket transports (exercised by the CLI integration tests).
    let force_transport_serve = std::env::var("ADB_INCREMENTAL_TRANSPORT_SERVE")
        .map(|value| value != "0")
        .unwrap_or(false);
    let raw_fd = if force_transport_serve { None } else { transport.as_raw_fd() };
    if transport.is_server_forwarding() {
        // A smart-socket service is already a raw byte channel, exactly what
        // the AOSP inc-server consumes. No A_WRTE pump is needed.
        let Some(connection_fd) = raw_fd else {
            return Err("incremental install: selected server socket has no raw fd".to_string());
        };
        return start_inc_server_and_stream_signed_files(executor, connection_fd, database)
            .map(|server| IncServerProcesses { pump: None, server });
    }
    let Some(transport_fd) = raw_fd else {
        // No handable raw socket (a userspace TLS session): the transport
        // cannot cross exec, so the serving process fork-continues instead.
        return start_forked_server(transport, local_id, remote_id, database);
    };

    // Plain-byte channel between the pump and the inc-server. CLOEXEC keeps
    // each end out of the other child (the spawn helper only clears it for
    // the fds it is told to inherit).
    let (channel_server_fd, channel_pump_fd) =
        adb_socketpair().map_err(|_| "adb: failed to create socket pair for inc-pump".to_string())?;
    close_on_exec(channel_server_fd);
    close_on_exec(channel_pump_fd);

    // The pump inherits the transport socket and outlives this process; it
    // translates A_WRTE frames ↔ plain channel bytes.
    let transport_fd_str = transport_fd.to_string();
    let channel_pump_fd_str = channel_pump_fd.to_string();
    let local_id_str = local_id.to_string();
    let remote_id_str = remote_id.to_string();
    let pump_args: [&str; 5] = [
        "inc-pump",
        &transport_fd_str,
        &channel_pump_fd_str,
        &local_id_str,
        &remote_id_str,
    ];
    let pump = match adb_launch_process(executor, &pump_args, &[transport_fd, channel_pump_fd]) {
        Ok(pid) => pid,
        Err(_) => {
            adb_close(channel_server_fd);
            adb_close(channel_pump_fd);
            return Err("adb: failed to fork".to_string());
        }
    };
    adb_close(channel_pump_fd);

    // The inc-server spawn + wait is the AOSP launcher. On failure both
    // children are killed; on success the caller owns the (channel, print)
    // handoff and the pair may keep streaming.
    let result = start_inc_server_and_stream_signed_files(executor, channel_server_fd, database);
    adb_close(channel_server_fd);
    match result {
        Ok(server) => Ok(IncServerProcesses {
            pump: Some(pump),
            server,
        }),
        Err(error) => {
            unsafe {
                libc::kill(pump, libc::SIGTERM);
            }
            Err(error)
        }
    }
}

/// Fork-continue serving: the child keeps the live transport session (its
/// socket cannot cross `exec` when TLS lives in userspace) and serves over
/// the framed transport until the session ends. The child never returns into
/// the caller's stack — it serves and `_exit`s.
fn start_forked_server(
    transport: &mut dyn Transport,
    local_id: u32,
    remote_id: u32,
    database: &[IsDatabaseEntry],
) -> Result<IncServerProcesses, String> {
    use crate::server::sysdeps_unix::{adb_close, adb_socketpair, close_on_exec};

    // Forking is only safe from a single-threaded process; refuse anything
    // else (callers fall back) rather than risk a wedged child.
    if process_thread_count() > 1 {
        return Err(
            "incremental install: cannot fork the serving process from a multithreaded caller"
                .to_string(),
        );
    }

    // Open the signed files before forking so errors surface here.
    let mut files = Vec::with_capacity(database.len());
    for entry in database {
        let IsDatabaseEntry::Signed { path, .. } = entry else {
            continue;
        };
        files.push(ServerFile::open_local(&path.to_string_lossy())?);
    }

    // Child output channel (server → this process).
    let (pipe_read_fd, pipe_write_fd) = adb_socketpair()
        .map_err(|_| "adb: failed to create socket pair for child to print to parent".to_string())?;
    // The read end stays in this process only (fork ignores CLOEXEC, but keep
    // the invariant for any future exec).
    close_on_exec(pipe_read_fd);

    let pid = unsafe { libc::fork() };
    if pid < 0 {
        adb_close(pipe_read_fd);
        adb_close(pipe_write_fd);
        return Err("adb: failed to fork".to_string());
    }
    if pid == 0 {
        // Child: detach from the terminal like `serve()` does, drop the
        // inherited read end, then serve until the session ends.
        println!("Serving...");
        use std::io::Write as _;
        let _ = std::io::stdout().flush();
        adb_close(pipe_read_fd);
        unsafe {
            libc::close(libc::STDIN_FILENO);
            libc::close(libc::STDOUT_FILENO);
        }
        let mut server = IncrementalServer::new(files);
        server.serve_over_transport(transport, local_id, remote_id, pipe_write_fd);
        unsafe { libc::_exit(0) };
    }

    // Parent: wait for pm's verdict; on failure kill the server child.
    adb_close(pipe_write_fd);
    match wait_for_installation_fd(pipe_read_fd) {
        Ok(()) => {
            adb_close(pipe_read_fd);
            Ok(IncServerProcesses { pump: None, server: pid })
        }
        Err(error) => {
            unsafe {
                libc::kill(pid, libc::SIGTERM);
            }
            adb_close(pipe_read_fd);
            Err(error)
        }
    }
}

/// Thread count of this process (the fork-continue safety gate), from
/// `/proc/self/status`; treated as 1 when unknown.
fn process_thread_count() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status
                .lines()
                .find_map(|line| line.strip_prefix("Threads:")?.trim().parse::<u64>().ok())
        })
        .unwrap_or(1)
}

/// AOSP `should_use_incremental_by_default` (incremental.cpp:295-315):
/// every file must exist, and v4-signature-requiring files (.apk/.sdm) must
/// carry a valid `.idsig` whose tree size matches the file size.
pub fn should_use_incremental_by_default(files: &[&Path]) -> bool {
    for file in files {
        let metadata = match std::fs::metadata(file) {
            Ok(metadata) => metadata,
            Err(_) => return false,
        };
        let path_string = file.to_string_lossy();
        if requires_v4_signature(&path_string) {
            let Ok(signature) = read_signature(&idsig_path_for(file)) else {
                return false;
            };
            if validate_signature(&signature.signature, signature.tree_size, metadata.len() as i64)
                .is_err()
            {
                return false;
            }
        }
    }
    true
}

/// AOSP signature path convention (incremental.cpp:129): `<file>` + ".idsig".
fn idsig_path_for(file: &Path) -> std::path::PathBuf {
    let mut path = file.as_os_str().to_os_string();
    path.push(incremental_utils::IDSIG_EXTENSION);
    std::path::PathBuf::from(path)
}

/// AOSP `ISDatabaseEntry` hierarchy (incremental.cpp:60-110): one entry per
/// input file, carrying its IncrementalServer file id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IsDatabaseEntry {
    /// `ISSignedDatabaseEntry` — v4-signed, later streamed by inc-server.
    Signed {
        filename: String,
        size: u64,
        file_id: i32,
        /// Base64-encoded signature (with embedded length prefixes).
        signature: String,
        /// Local path, needed by inc-server args (incremental.cpp:455-457).
        path: std::path::PathBuf,
    },
    /// `ISUnsignedDatabaseEntry` — sent over the connection stdin before
    /// any signed streaming (incremental.cpp:96-110). AOSP holds an open
    /// fd; this port records `local_path` and re-opens at send time.
    Unsigned {
        filename: String,
        size: u64,
        file_id: i32,
        local_path: std::path::PathBuf,
    },
}

impl IsDatabaseEntry {
    pub fn is_v4_signed(&self) -> bool {
        matches!(self, IsDatabaseEntry::Signed { .. })
    }

    pub fn file_id(&self) -> i32 {
        match self {
            IsDatabaseEntry::Signed { file_id, .. } | IsDatabaseEntry::Unsigned { file_id, .. } => *file_id,
        }
    }

    /// AOSP `serialize()` (incremental.cpp:85-92):
    /// signed → `filename:size:file_id:signature:protocolVersion`,
    /// unsigned → `filename:size:file_id`. kProtocolVersion = 1
    /// (incremental.cpp:94).
    pub fn serialize(&self) -> String {
        const PROTOCOL_VERSION: i32 = 1;
        match self {
            IsDatabaseEntry::Signed {
                filename,
                size,
                file_id,
                signature,
                ..
            } => format!("{filename}:{size}:{file_id}:{signature}:{PROTOCOL_VERSION}"),
            IsDatabaseEntry::Unsigned {
                filename,
                size,
                file_id,
                ..
            } => format!("{filename}:{size}:{file_id}"),
        }
    }
}

/// AOSP `CheckPolicy` (incremental.cpp:44-49).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckPolicy {
    Normal,
    /// Allows missing signatures for files that would normally require a v4
    /// signature (stderr warning instead of failure).
    AllowMissingSignatures,
}

/// AOSP `build_database` (incremental.cpp:181-267): read `.idsig` for every
/// file, validate v4 signatures per check policy, then assign file ids —
/// signed files first (ids match list indexes so inc-server args line up),
/// unsigned files after, both in input order.
pub fn build_database(
    files: &[&Path],
    check_policy: CheckPolicy,
) -> Result<Vec<IsDatabaseEntry>, String> {
    let mut signatures_by_file: Vec<(std::path::PathBuf, Vec<u8>, i32)> = Vec::new();
    for file in files {
        let signature = read_signature(&idsig_path_for(file))?;
        if requires_v4_signature(&file.to_string_lossy()) && signature.signature.is_empty() {
            let message = format!("V4 signature missing for '{}'", file.display());
            if check_policy == CheckPolicy::AllowMissingSignatures {
                eprintln!("{message}.");
            } else {
                return Err(message);
            }
        }
        signatures_by_file.push((file.to_path_buf(), signature.signature, signature.tree_size));
    }

    let mut database = Vec::with_capacity(files.len());
    let mut file_id: i32 = 0;

    // Signed files first: file ids must equal list indexes (incremental.cpp:232-237).
    for (file, signature, tree_size) in &signatures_by_file {
        if signature.is_empty() {
            continue;
        }
        let size = std::fs::metadata(file)
            .map_err(|error| format!("Failed to open input file '{}': {}", file.display(), error))?
            .len();
        validate_signature(signature, *tree_size, size as i64)?;
        database.push(IsDatabaseEntry::Signed {
            filename: file
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or_else(|| format!("Invalid filename: {}", file.display()))?
                .to_string(),
            size,
            file_id: {
                let id = file_id;
                file_id += 1;
                id
            },
            signature: encode_signature(signature),
            path: file.clone(),
        });
    }

    // Unsigned files after, in input order (incremental.cpp:244-266).
    for (file, signature, _) in &signatures_by_file {
        if !signature.is_empty() {
            continue;
        }
        let size = std::fs::metadata(file)
            .map_err(|error| format!("Failed to open input file '{}': {}", file.display(), error))?
            .len();
        database.push(IsDatabaseEntry::Unsigned {
            filename: file
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or_else(|| format!("Invalid filename: {}", file.display()))?
                .to_string(),
            size,
            file_id: {
                let id = file_id;
                file_id += 1;
                id
            },
            local_path: file.clone(),
        });
    }

    Ok(database)
}

/// AOSP `connect_and_send_database` (incremental.cpp:269-293): the service
/// string is `abb_exec:package\0install-incremental\0<passthrough...>\0<entries...>`
/// — NUL-joined raw args over the device `abb_exec` service.
pub fn incremental_service_string(
    database: &[IsDatabaseEntry],
    passthrough_args: &[String],
) -> String {
    let mut args: Vec<String> = vec!["package".to_string(), "install-incremental".to_string()];
    args.extend(passthrough_args.iter().cloned());
    args.extend(database.iter().map(|entry| entry.serialize()));
    let mut service = String::from("abb_exec:");
    service.push_str(&args.join("\0"));
    service
}

/// Open the incremental connection: `abb_exec:` service with the database
/// arguments (AOSP `connect_and_send_database`, incremental.cpp:285-289).
/// Returns (local_id, remote_id) of the open stream; subsequent writes go
/// to `pm` shell's stdin, reads come from its stdout.
pub fn connect_incremental(
    transport: &mut dyn Transport,
    database: &[IsDatabaseEntry],
    passthrough_args: &[String],
) -> Result<(u32, u32), Box<dyn std::error::Error>> {
    let service = incremental_service_string(database, passthrough_args);
    if transport.is_server_forwarding() {
        // After a smart-socket service OKAY this is a raw byte stream. ADB
        // A_OPEN/A_WRTE framing belongs only to a direct adbd connection.
        transport.reconnect_for_service()?;
        transport.send_host_request(&service)?;
        transport.read_status()?;
        return Ok((0, 0));
    }
    super::protocol::open_service(transport, &service, 1)
}

/// AOSP `send_unsigned_files` (incremental.cpp:317-335): stream each
/// unsigned file's raw bytes over the connection before any signed streaming
/// begins. AOSP keeps open fds in the database entries; this port re-opens
/// from `Unsigned.local_path` (recorded deviation — no fd table).
pub fn send_unsigned_files(
    transport: &mut dyn Transport,
    local_id: u32,
    remote_id: u32,
    database: &[IsDatabaseEntry],
) -> Result<(), Box<dyn std::error::Error>> {
    let mut printed = false;
    for entry in database {
        let IsDatabaseEntry::Unsigned { local_path, .. } = entry else {
            continue;
        };
        if !printed {
            println!("Sending unsigned files...");
            printed = true;
        }
        let mut file = std::fs::File::open(local_path)?;
        let mut chunk = vec![0u8; 64 * 1024];
        loop {
            let length = file.read(&mut chunk)?;
            if length == 0 {
                break;
            }
            if transport.is_server_forwarding() {
                std::io::Write::write_all(transport, &chunk[..length])?;
                std::io::Write::flush(transport)?;
                continue;
            }
            let mut pending = Vec::new();
            super::adb_install::write_exec_payload(
                transport,
                local_id,
                remote_id,
                &chunk[..length],
                &mut pending,
            )?;
        }
    }
    Ok(())
}

/// AOSP `wait_for_installation` (incremental.cpp:341-386): read up to 256
/// bytes of `pm` output; "Success" wins, "Failure [...]" fails, anything
/// else is a parse error. Streaming may still be running when this returns.
pub fn wait_for_installation(
    transport: &mut dyn Transport,
    local_id: u32,
    remote_id: u32,
) -> Result<String, Box<dyn std::error::Error>> {
    const MAX_MESSAGE_SIZE: usize = 256;
    let output = super::adb_install::read_exec_output(transport, local_id, remote_id, Vec::new())?;
    let truncated: String = output.chars().take(MAX_MESSAGE_SIZE).collect();
    if truncated.contains("Success") {
        return Ok(truncated);
    }
    if let Some(begin) = truncated.find("Failure [") {
        if truncated.rfind(']').is_some_and(|end| end >= begin) {
            return Err(format!("Install failed: {}", truncated.trim()).into());
        }
    }
    if truncated.chars().count() == MAX_MESSAGE_SIZE {
        return Err("Output too long".into());
    }
    Err(format!("Failed to parse output: {}", truncated.trim()).into())
}

/// AOSP `wait_for_installation` fd variant (incremental.cpp:338-386): read the
/// child inc-server's output. Blocks until `kMaxMessageSize` bytes are read or
/// the pipe reaches EOF (short read — the child exited), then echoes the text
/// and parses "Success" / "Failure [...]". Streaming may still be running when
/// this returns.
pub fn wait_for_installation_fd(read_fd: std::os::unix::io::RawFd) -> Result<(), String> {
    const MAX_MESSAGE_SIZE: usize = 256;
    // AOSP ReadFdExactly: fill the buffer or stop at EOF (EOF is not an
    // error; other read failures are).
    let mut child_stdout = vec![0u8; MAX_MESSAGE_SIZE];
    let mut length = 0usize;
    while length < MAX_MESSAGE_SIZE {
        match crate::server::sysdeps_unix::adb_read(read_fd, &mut child_stdout[length..]) {
            Ok(0) => break,
            Ok(read) => length += read,
            Err(error) => return Err(format!("Failed to read output: {error}")),
        }
    }
    // Truncate at the first NUL; bytes past `length` stay zero-initialized
    // (AOSP relies on std::string::resize's '\0' fill for the same effect).
    let len = child_stdout
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(MAX_MESSAGE_SIZE);
    let text = String::from_utf8_lossy(&child_stdout[..len]).into_owned();

    print!("{text}");
    if !text.ends_with('\n') {
        println!();
    }

    // Wait till installation either succeeds or fails.
    if text.contains("Success") {
        return Ok(());
    }
    // On failure, wait for the full message.
    if let Some(begin) = text.find("Failure [") {
        if let Some(end) = text.rfind(']') {
            if end >= begin {
                return Err("Install failed".to_string());
            }
        }
    }
    if len == MAX_MESSAGE_SIZE {
        return Err("Output too long".to_string());
    }
    Err("Failed to parse output".to_string())
}

/// AOSP `start_inc_server_and_stream_signed_files` (incremental.cpp:363-434):
/// spawn `<inc_server_exe> inc-server <connection_fd> <print_fd> <signed files...>`
/// with the connection and print fds inherited, then block until `pm` has
/// received enough blocks to declare Success/Failure. The child keeps
/// streaming afterwards; on failure it is killed (SIGTERM, matching
/// `Process::kill()`).
///
/// The caller supplies the executable path (AOSP uses `GetExecutablePath()`;
/// tests point this at a fixture).
pub fn start_inc_server_and_stream_signed_files(
    inc_server_exe: &str,
    connection_fd: std::os::unix::io::RawFd,
    database: &[IsDatabaseEntry],
) -> Result<libc::pid_t, String> {
    use crate::server::sysdeps_unix::{adb_close, adb_launch_process, adb_socketpair, close_on_exec};

    // Pipe for the child process to write output to the parent.
    let (pipe_read_fd, pipe_write_fd) = adb_socketpair()
        .map_err(|_| "adb: failed to create socket pair for child to print to parent".to_string())?;
    // The read end must not leak into the child.
    close_on_exec(pipe_read_fd);

    // We spawn an incremental server that will be up until all blocks have
    // been fed to the Package Manager. This could take a long time depending
    // on the size of the files to stream so we use a process able to outlive
    // adb. Note that there might not be any signed files in the database, in
    // which case we still need to spawn the server to process the output from
    // `pm`.
    let mut args: Vec<String> = vec![
        "inc-server".to_string(),
        connection_fd.to_string(),
        pipe_write_fd.to_string(),
    ];
    for entry in database {
        let IsDatabaseEntry::Signed { path, file_id, .. } = entry else {
            continue;
        };
        // The incremental server assumes the argument position is the file id.
        debug_assert_eq!(*file_id as usize, args.len() - 3);
        args.push(path.to_string_lossy().into_owned());
    }
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let child = match adb_launch_process(inc_server_exe, &arg_refs, &[connection_fd, pipe_write_fd]) {
        Ok(pid) => pid,
        Err(_) => {
            adb_close(pipe_read_fd);
            adb_close(pipe_write_fd);
            return Err("adb: failed to fork".to_string());
        }
    };
    // Close the write FD, so that reads on the read FD return as soon as the
    // child process exits (incremental.cpp:420-422).
    adb_close(pipe_write_fd);

    // Block until the Package Manager has received enough blocks to declare
    // the installation successful or failed. Meanwhile, the incremental
    // server is still sending blocks to the device.
    match wait_for_installation_fd(pipe_read_fd) {
        Ok(()) => {
            adb_close(pipe_read_fd);
            Ok(child)
        }
        Err(error) => {
            // AOSP's `server_killer` scope guard: the child may still be
            // streaming blocks; kill it (SIGTERM like `Process::kill()`; the
            // process exits before the caller needs the pid, so no reap).
            unsafe {
                libc::kill(child, libc::SIGTERM);
            }
            adb_close(pipe_read_fd);
            Err(error)
        }
    }
}

/// AOSP incremental `--wait` (adb_install.cpp:346-348): block until the
/// inc-server process exits (the streaming session ended).
pub fn wait_for_incremental_server(pid: libc::pid_t) {
    let mut status = 0;
    unsafe {
        libc::waitpid(pid, &mut status, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use adb_protocol::{AdbMessageHeader, TransportError, A_CLSE, A_OKAY, A_WRTE};
    use std::io::{Read, Write};

    fn write_idsig(path: &Path, file_size: i64) {
        // Minimal valid .idsig v2 header whose treeSize matches `file_size`:
        // version=2, hashingInfo=[4]abcd, signingInfo=[3]xyz,
        // treeSize=verity_tree_size_for_file(file_size).
        let mut input = Vec::new();
        input.extend_from_slice(&2i32.to_le_bytes());
        input.extend_from_slice(&4i32.to_le_bytes());
        input.extend_from_slice(b"abcd");
        input.extend_from_slice(&3i32.to_le_bytes());
        input.extend_from_slice(b"xyz");
        input.extend_from_slice(&(verity_tree_size_for_file(file_size) as i32).to_le_bytes());
        std::fs::write(path, input).unwrap();
    }

    #[test]
    fn should_use_incremental_requires_valid_idsig_for_apks() {
        let root = std::env::temp_dir().join(format!("incr-default-{}", std::process::id()));

        // Missing file → false.
        assert!(!should_use_incremental_by_default(&[&root.join("gone.apk")]));

        // .apk without .idsig → signature empty → validate passes?? No:
        // read_signature returns empty for ENOENT and validate_signature
        // passes only when tree size expectation is 0 — a real APK is bigger.
        let apk = root.join("app.apk");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(&apk, vec![0u8; 8192]).unwrap();
        assert!(!should_use_incremental_by_default(&[apk.as_path()]));

        // With a matching .idsig → true.
        write_idsig(&root.join("app.apk.idsig"), 8192);
        assert!(should_use_incremental_by_default(&[apk.as_path()]));

        // Wrong tree size → false.
        let mut bad = Vec::new();
        bad.extend_from_slice(&2i32.to_le_bytes());
        bad.extend_from_slice(&0i32.to_le_bytes());
        bad.extend_from_slice(&0i32.to_le_bytes());
        bad.extend_from_slice(&999i32.to_le_bytes());
        std::fs::write(root.join("app.apk.idsig"), bad).unwrap();
        assert!(!should_use_incremental_by_default(&[apk.as_path()]));

        // Non-apk file without idsig → still true (no v4 requirement).
        let txt = root.join("notes.txt");
        std::fs::write(&txt, b"hello").unwrap();
        assert!(should_use_incremental_by_default(&[txt.as_path()]));

        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn build_database_assigns_signed_ids_first_then_unsigned() {
        let root = std::env::temp_dir().join(format!("incr-db-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();

        // Signed APK (8192 bytes = 2 blocks, needs tree size 4096).
        let apk = root.join("app.apk");
        std::fs::write(&apk, vec![0u8; 8192]).unwrap();
        write_idsig(&root.join("app.apk.idsig"), 8192);

        // Unsigned non-apk file (no v4 requirement, no idsig).
        let txt = root.join("notes.txt");
        std::fs::write(&txt, b"hello").unwrap();

        let database = build_database(
            &[apk.as_path(), txt.as_path()],
            CheckPolicy::Normal,
        )
        .unwrap();

        assert_eq!(database.len(), 2);
        // Signed first, file_id 0 = its list index; carries base64 signature + path.
        match &database[0] {
            IsDatabaseEntry::Signed {
                filename,
                size,
                file_id,
                signature,
                path,
            } => {
                assert_eq!(filename, "app.apk");
                assert_eq!(*size, 8192);
                assert_eq!(*file_id, 0);
                assert_eq!(path, &apk);
                assert!(!signature.is_empty());
            }
            other => panic!("expected signed entry first, got {other:?}"),
        }
        // Unsigned after, id 1; serialization omits signature/version.
        match &database[1] {
            IsDatabaseEntry::Unsigned {
                filename,
                size,
                file_id,
                ..
            } => {
                assert_eq!(filename, "notes.txt");
                assert_eq!(*size, 5);
                assert_eq!(*file_id, 1);
            }
            other => panic!("expected unsigned entry second, got {other:?}"),
        }

        assert_eq!(
            database[0].serialize(),
            format!("app.apk:8192:0:{}:1", database[0].serialize().split(':').nth(3).unwrap())
        );
        assert_eq!(database[1].serialize(), "notes.txt:5:1");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn build_database_rejects_missing_v4_signature_under_normal_policy() {
        let root = std::env::temp_dir().join(format!("incr-db-miss-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let apk = root.join("bare.apk");
        std::fs::write(&apk, vec![0u8; 8192]).unwrap();

        let error = build_database(&[apk.as_path()], CheckPolicy::Normal).unwrap_err();
        assert!(error.contains("V4 signature missing"), "{error}");

        // AllowMissingSignatures warns but proceeds — the file lands unsigned.
        let database = build_database(&[apk.as_path()], CheckPolicy::AllowMissingSignatures).unwrap();
        assert_eq!(database.len(), 1);
        assert!(matches!(database[0], IsDatabaseEntry::Unsigned { .. }));

        std::fs::remove_dir_all(root).unwrap();
    }

    /// Fake abb_exec stream peer: expects one A_OPEN (records the service
    /// string), OKAYs it, consumes A_WRTE payloads with per-chunk OKAYs
    /// (non-1 remote id, matching install-domain fake peers), then answers
    /// with a configurable final WRTE + CLSE.
    struct FakeAbbStream {
        incoming: std::collections::VecDeque<(AdbMessageHeader, Vec<u8>)>,
        opened_services: Vec<String>,
        streamed_bytes: Vec<u8>,
        final_output: Vec<u8>,
        close_pending: bool,
    }

    impl FakeAbbStream {
        fn new(final_output: &[u8]) -> Self {
            Self {
                incoming: std::collections::VecDeque::new(),
                opened_services: Vec::new(),
                streamed_bytes: Vec::new(),
                final_output: final_output.to_vec(),
                close_pending: false,
            }
        }

        fn enqueue(&mut self, command: u32, arg0: u32, arg1: u32, payload: &[u8]) {
            self.incoming.push_back((
                AdbMessageHeader::new(command, arg0, arg1, payload),
                payload.to_vec(),
            ));
        }
    }

    impl Read for FakeAbbStream {
        fn read(&mut self, _buffer: &mut [u8]) -> std::io::Result<usize> {
            Ok(0)
        }
    }

    impl Write for FakeAbbStream {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            Ok(buffer.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Transport for FakeAbbStream {
        fn send_message(
            &mut self,
            header: &AdbMessageHeader,
            payload: &[u8],
        ) -> Result<(), TransportError> {
            const REMOTE_ID: u32 = 97;
            match header.command {
                adb_protocol::A_OPEN => {
                    let destination = String::from_utf8_lossy(payload).into_owned();
                    self.opened_services.push(destination);
                    self.enqueue(adb_protocol::A_OKAY, REMOTE_ID, header.arg0, &[]);
                }
                adb_protocol::A_WRTE => {
                    if header.arg1 != REMOTE_ID {
                        return Err(TransportError::Protocol(format!(
                            "host wrote to stream {}, expected {REMOTE_ID}",
                            header.arg1
                        )));
                    }
                    self.streamed_bytes.extend_from_slice(payload);
                    self.enqueue(adb_protocol::A_OKAY, REMOTE_ID, header.arg0, &[]);
                }
                adb_protocol::A_CLSE => {
                    if header.arg1 != REMOTE_ID || !self.close_pending {
                        return Err(TransportError::Protocol("unexpected A_CLSE".into()));
                    }
                    self.close_pending = false;
                }
                _ => {}
            }
            Ok(())
        }

        fn recv_message(&mut self) -> Result<(AdbMessageHeader, Vec<u8>), TransportError> {
            self.incoming
                .pop_front()
                .ok_or_else(|| TransportError::Protocol("fake abb stream exhausted".into()))
        }
    }

    #[test]
    fn connect_send_unsigned_and_wait_roundtrip_over_abb_exec() {
        let root = std::env::temp_dir().join(format!("incr-stream-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let unsigned_file = root.join("data.txt");
        std::fs::write(&unsigned_file, b"unsigned-payload").unwrap();

        let database = vec![IsDatabaseEntry::Unsigned {
            filename: "data.txt".into(),
            size: 15,
            file_id: 0,
            local_path: unsigned_file.clone(),
        }];

        let mut peer = FakeAbbStream::new(b"Success\n");
        let (local_id, remote_id) = connect_incremental(&mut peer, &database, &["-r".to_string()]).unwrap();

        // Service string opened on the wire with non-1 remote id.
        assert_eq!(
            peer.opened_services,
            ["abb_exec:package\0install-incremental\0-r\0data.txt:15:0"]
        );

        send_unsigned_files(&mut peer, local_id, remote_id, &database).unwrap();
        assert_eq!(peer.streamed_bytes, b"unsigned-payload");

        // Trigger the final output delivery.
        peer.enqueue(A_WRTE, remote_id, local_id, &peer.final_output.clone());
        peer.close_pending = true;
        peer.enqueue(A_CLSE, remote_id, local_id, &[]);
        let output = wait_for_installation(&mut peer, local_id, remote_id).unwrap();
        assert!(output.contains("Success"));

        assert!(!peer.close_pending);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn wait_for_installation_parses_failure_and_garbage() {
        // Failure [...] → error containing the message.
        let mut peer = FakeAbbStream::new(b"Failure [INSTALL_FAILED_INVALID_APK]\n");
        peer.enqueue(A_WRTE, 97, 1, &peer.final_output.clone());
        peer.close_pending = true;
        peer.enqueue(A_CLSE, 97, 1, &[]);
        let error = wait_for_installation(&mut peer, 1, 97).unwrap_err().to_string();
        assert!(error.contains("Install failed"), "{error}");

        // Garbage → parse error.
        let mut peer = FakeAbbStream::new(b"what is this");
        peer.enqueue(A_WRTE, 97, 1, &peer.final_output.clone());
        peer.close_pending = true;
        peer.enqueue(A_CLSE, 97, 1, &[]);
        let error = wait_for_installation(&mut peer, 1, 97).unwrap_err().to_string();
        assert!(error.contains("Failed to parse output"), "{error}");
    }

    #[test]
    fn incremental_service_string_is_abb_exec_with_nul_joined_entries() {
        let entries = vec![
            IsDatabaseEntry::Signed {
                filename: "a.apk".into(),
                size: 4096,
                file_id: 0,
                signature: "QUJD".into(),
                path: std::path::PathBuf::from("/tmp/a.apk"),
            },
            IsDatabaseEntry::Unsigned {
                filename: "b.txt".into(),
                size: 3,
                file_id: 1,
                local_path: std::path::PathBuf::from("/tmp/b.txt"),
            },
        ];

        let service = incremental_service_string(&entries, &["-r".to_string()]);
        assert_eq!(
            service,
            "abb_exec:package\0install-incremental\0-r\0a.apk:4096:0:QUJD:1\0b.txt:3:1"
        );
    }

    #[test]
    fn wait_for_installation_fd_parses_success_failure_and_garbage() {
        use crate::server::sysdeps_unix::{adb_close, adb_pipe, adb_write};

        // Success: the child prints and closes the pipe (EOF).
        let (read_fd, write_fd) = adb_pipe().unwrap();
        let writer = std::thread::spawn(move || {
            adb_write(write_fd, b"Performing Streamed Install\nSuccess\n").unwrap();
            adb_close(write_fd);
        });
        assert_eq!(wait_for_installation_fd(read_fd), Ok(()));
        writer.join().unwrap();
        adb_close(read_fd);

        // Failure [...] → "Install failed".
        let (read_fd, write_fd) = adb_pipe().unwrap();
        let writer = std::thread::spawn(move || {
            adb_write(write_fd, b"Failure [INSTALL_FAILED_TEST]").unwrap();
            adb_close(write_fd);
        });
        assert_eq!(
            wait_for_installation_fd(read_fd),
            Err("Install failed".to_string())
        );
        writer.join().unwrap();
        adb_close(read_fd);

        // Garbage → "Failed to parse output".
        let (read_fd, write_fd) = adb_pipe().unwrap();
        let writer = std::thread::spawn(move || {
            adb_write(write_fd, b"what is this").unwrap();
            adb_close(write_fd);
        });
        assert_eq!(
            wait_for_installation_fd(read_fd),
            Err("Failed to parse output".to_string())
        );
        writer.join().unwrap();
        adb_close(read_fd);

        // 256 non-NUL bytes with no verdict → "Output too long".
        let (read_fd, write_fd) = adb_pipe().unwrap();
        let writer = std::thread::spawn(move || {
            adb_write(write_fd, &[b'x'; 256]).unwrap();
            adb_close(write_fd);
        });
        assert_eq!(
            wait_for_installation_fd(read_fd),
            Err("Output too long".to_string())
        );
        writer.join().unwrap();
        adb_close(read_fd);
    }

    /// Read exactly `buf.len()` bytes, failing fast if the peer stalls.
    fn read_exact_fd(fd: std::os::unix::io::RawFd, buf: &mut [u8]) {
        use crate::server::sysdeps_unix::{adb_poll, adb_read};
        let mut filled = 0;
        while filled < buf.len() {
            let ready = adb_poll(fd, libc::POLLIN, 5000).unwrap();
            assert_eq!(ready, 1, "timed out waiting for child data on fd {fd}");
            let read = adb_read(fd, &mut buf[filled..]).unwrap();
            assert!(read > 0, "unexpected EOF on fd {fd}");
            filled += read;
        }
    }

    /// Absolute path of the python3 interpreter, for fixture shebangs.
    fn python3_path() -> Option<String> {
        let output = std::process::Command::new("python3")
            .args(["-c", "import sys; print(sys.executable)"])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if path.is_empty() {
            None
        } else {
            Some(path)
        }
    }

    #[test]
    fn start_inc_server_spawns_child_with_inherited_fds_and_waits() {
        use crate::server::sysdeps_unix::{adb_close, adb_socketpair};

        // The fixture needs an interpreter shebang that resolves on both
        // Termux (no /usr/bin) and CI hosts; detect python3's absolute path.
        let Some(python) = python3_path() else {
            eprintln!("python3 not available; skipping launcher fixture test");
            return;
        };

        // Fixture "inc-server": dumps its argv, writes OKAY to the connection
        // fd and "Success" to the print fd, then exits.
        let root = std::env::temp_dir().join(format!("inc-launch-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let script = root.join("fake-inc-server.py");
        let mut fixture = String::new();
        fixture.push_str(&format!("#!{python}\n"));
        fixture.push_str("import os, sys\n");
        fixture.push_str("with open(sys.argv[0] + '.args', 'w') as f:\n");
        fixture.push_str("    f.write('\\0'.join(sys.argv[1:]))\n");
        fixture.push_str("os.write(int(sys.argv[2]), b'OKAY')\n");
        fixture.push_str("os.write(int(sys.argv[3]), b'Performing Streamed Install\\nSuccess\\n')\n");
        std::fs::write(&script, fixture).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        let apk = root.join("fake.apk");
        std::fs::write(&apk, b"payload").unwrap();
        let database = vec![IsDatabaseEntry::Signed {
            filename: "fake.apk".into(),
            size: 7,
            file_id: 0,
            signature: "QUJD".into(),
            path: apk.clone(),
        }];

        let (conn_child, conn_peer) = adb_socketpair().unwrap();
        let pid = start_inc_server_and_stream_signed_files(
            script.to_str().unwrap(),
            conn_child,
            &database,
        )
        .unwrap();

        // The child really got the inherited connection fd...
        let mut okay = [0u8; 4];
        read_exact_fd(conn_peer, &mut okay);
        assert_eq!(&okay, b"OKAY");

        // ...and the expected argv: inc-server <conn_fd> <print_fd> <apk>.
        let dump = std::fs::read(format!("{}.args", script.display())).unwrap();
        let args: Vec<String> = dump
            .split(|byte| *byte == 0)
            .map(|part| String::from_utf8_lossy(part).into_owned())
            .collect();
        assert_eq!(args[0], "inc-server");
        assert_eq!(args[1], conn_child.to_string());
        assert!(args[2].parse::<i32>().is_ok(), "print fd: {}", args[2]);
        assert_eq!(args[3], apk.to_string_lossy());

        // Reap the (already exited) child.
        let mut status = 0;
        unsafe {
            libc::waitpid(pid, &mut status, 0);
        }

        adb_close(conn_child);
        adb_close(conn_peer);
        let _ = std::fs::remove_dir_all(&root);
    }
}
