# Fastboot USB without hardware (userspace usbfs fixture)

Build the native, dynamically linked Rust CLI and run it as a normal user:

```sh
# Cargo.lock is ignored by this project; create it if this is a fresh checkout.
test -f Cargo.lock || cargo generate-lockfile
cargo build --locked -p adb-fastboot-cli --no-default-features --features usb --bin fastboot-rs
python3 -B scripts/fastboot-usbfs-fixture/run_usbfs.py target/debug/fastboot-rs
```

Reuse the same lockfile for comparison builds. Add `--offline` to the Cargo
commands when the required crates are already cached.

Requires Python 3, PRoot with working ptrace and a native C compiler with the
Linux USB UAPI headers. Use only a trusted local build. This is opt-in: neither
Cargo nor the production binary loads the interposer by default. On Termux,
if the native linker needs library paths, set `LIBRARY_PATH="$PREFIX/lib:/system/lib64"`
for the Cargo invocation only.

The runner masks `/dev/bus`, `/sys/bus/usb` and `/proc/bus` with private trees
and verifies the same directory and descriptor inode inside the process tree
that executes the CLI. It exercises three misbinding refusals before running
any CLI case. The interposer admits only a fixture regular-file FD, forwards
no ioctls, and communicates over a private Unix socketpair. PRoot is path
virtualization here, not a sandbox for arbitrary or untrusted binaries.

| Case | Required observation |
| --- | --- |
| `getvar-short` | A 7-byte completion yields exactly `version: 0.4`, without buffer padding. |
| `getvar-eof` | A zero-byte IN ends the command without any retry. |
| `flash-short` | The host retries only the remaining bytes until 1024 bytes arrive, consumes download OKAY, then writes `fixture_usbfs_a` exactly once. Slot B stays unchanged. |
| `flash-zero` | Zero progress on the remainder stops before flash; neither modeled slot changes. |
| `flash-disconnect` | `ENODEV` on the remainder stops before flash; neither modeled slot changes. |
| `flash-interrupted` / `flash-nomem` / `flash-out-timeout` | `EINTR`, `ENOMEM` or `ETIMEDOUT` after a short OUT stops without replaying the suffix or flashing. |
| `flash-status-timeout` | All bytes arrived, but the terminal download status timed out. No flash follows. |
| `flash-reject` | A terminal download FAIL is reported and prevents flash after all payload bytes. |
| `flash-large` | A 257 KiB payload crosses the 256 KiB ioctl cap, then a short second completion transfers 137 bytes. The third request carries only the remaining 887 bytes. |
| `claim-busy` / `claim-denied` / `claim-disconnected` | Preserve `EBUSY`/`EACCES`/`ENODEV` from disconnect-claim with no fallback claim, alternate setting or bulk. |
| `claim-unsupported` / `claim-fallback-denied` | `ENOTTY` permits one direct claim; rejection of that claim stops before alternate setting or bulk. |
| `alt-failure` | An alternate-setting error after a successful claim stops before bulk. |
| `probe-disconnected` / `probe-unsupported` | Inject `ENODEV` during erase's optional partition-type query and require no subsequent ioctl. A real Fastboot `FAILunsupported` packet on the same query still permits the modeled erase. |
| `probe-data` | An unexpected DATA reply to the partition-type query prevents further USB I/O and leaves both modeled slots unchanged. |
| `select-missing` | `-s FIXTURE-MISSING` with one device present exits nonzero, names the serial, and touches nothing: no claim, no commands, sentinel partitions unchanged. |
| `select-a` / `select-b` | With devices A and B present, `-s` claims and flashes only the named device; the other keeps its sentinel partitions and is never claimed. |
| `select-ambiguous` | Two devices without `-s` exit nonzero before any claim. |
| `select-duplicate-serial` | Two devices advertising the same serial exit nonzero before any claim. |
| `select-network-conflict` | `--usb` with a `tcp:` serial exits nonzero before any transport opens. |
| `candidate-stable` | Pause discovery of A and leave its node/serial/descriptors unchanged. Only A is claimed and written. |
| `candidate-gone` / `candidate-replaced` | Remove A or replace its node at the same bus/address with byte-identical descriptors and serial. Neither A nor B may receive a claim. |
| `candidate-serial-changed` / `candidate-descriptor-changed` | Keep the same inode but change the serial or valid endpoint descriptors. The host must refuse before claiming either device. |

Selection is deliberately stricter than AOSP: `open_device()`/`usb_open()`
accepts the first interface matching the `-s` predicate, while this port
requires an explicit selector to match exactly one candidate and a missing
selector to mean exactly one device. Silently picking a device could flash
the wrong physical target. `UsbfsFastbootDevice::open_first` keeps the
legacy first-pick for callers that knowingly want it.

The candidate-change cases use a FIFO in the private sysfs tree. Once the CLI
opens A's serial attribute during enumeration, the runner can change the
fixture before giving that reader the original serial. Reopening the node is
then checked against the discovery snapshot, before any claim. This tests
identity drift without sleeps as a synchronization condition, not real USB
hotplug or authentication of a serial number.

The real Rust CLI traverses discovery, claim, alternate setting and bulk
I/O as far as each case permits. The C shim implements the kernel ABI for
`USBDEVFS_BULK`: the nonnegative ioctl return is the transferred byte count;
`bulk.len` is the request. AOSP `system/core` at `android-17.0.0_r1`
(`545d2487e38192a2ce25040897ced877cf6b4f53`), `fastboot/usb_linux.cpp`,
uses that return in `LinuxUsbTransport::Read`; its write path uses URBs instead.
The Fastboot protocol peer and the two partitions are modeled in memory. This
does not exercise the real kernel USB driver, Android USB permissions, physical
enumeration or a vendor bootloader.

Use `--case NAME` for a focused run. Use `--output NEW_DIR` to retain the input
identities, candidate-change witness, per-case ioctl transcript, modeled slot
readback hashes and raw stdout/stderr. Otherwise the temporary output is
removed on exit. On mismatch the runner exits nonzero; there is no fallback to
a real device or TCP transport.
