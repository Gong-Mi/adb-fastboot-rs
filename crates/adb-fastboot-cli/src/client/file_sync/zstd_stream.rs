//! One standard Zstandard frame per SYNC file, not one per DATA record.

use std::cell::RefCell;
use std::io::{self, Read, Write};

use ruzstd::decoding::StreamingDecoder;
use ruzstd::encoding::{self, CompressionLevel};

// ruzstd's encoder expects infallible adapters. Remember the first real I/O
// error, stop reading the source and discard remaining encoder output. Never
// send SYNC DONE for a partial upload or let a peer refusal cause a panic.
pub(super) fn encode(source: &mut impl Read, sink: &mut impl Write) -> io::Result<()> {
    let error = RefCell::new(None);
    encoding::compress(
        EncoderInput {
            source,
            error: &error,
        },
        EncoderOutput {
            sink,
            error: &error,
        },
        CompressionLevel::Fastest,
    );
    error.into_inner().map_or(Ok(()), Err)
}

struct EncoderInput<'a, R> {
    source: &'a mut R,
    error: &'a RefCell<Option<io::Error>>,
}

impl<R: Read> Read for EncoderInput<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.error.borrow().is_some() {
            return Ok(0);
        }
        loop {
            match self.source.read(buf) {
                Ok(n) => return Ok(n),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    self.error.replace(Some(error));
                    return Ok(0);
                }
            }
        }
    }
}

struct EncoderOutput<'a, W> {
    sink: &'a mut W,
    error: &'a RefCell<Option<io::Error>>,
}

impl<W: Write> Write for EncoderOutput<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.error.borrow().is_none() {
            if let Err(error) = self.sink.write_all(bytes) {
                self.error.replace(Some(error));
            }
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Read and replay the frame header only after checking its pre-allocation
/// window bound. AOSP's level-1 encoder is well below this 8 MiB limit.
fn read_header(input: &mut impl Read) -> io::Result<(Vec<u8>, Option<u64>)> {
    let mut header = vec![0; 5];
    input.read_exact(&mut header)?;
    if header[..4] != *b"\x28\xb5\x2f\xfd" {
        return Err(invalid("invalid Zstd frame magic"));
    }
    let descriptor = header[4];
    let single_segment = descriptor & 0x20 != 0;
    if !single_segment {
        let mut window = [0];
        input.read_exact(&mut window)?;
        // Exponent 13 means 1 << (10 + 13); a nonzero mantissa adds to it.
        if window[0] > 13 << 3 {
            return Err(invalid("Zstd window exceeds 8 MiB"));
        }
        header.push(window[0]);
    }
    let dict_bytes = [0, 1, 2, 4][usize::from(descriptor & 3)];
    let size_bytes = [usize::from(single_segment), 2, 4, 8][usize::from(descriptor >> 6)];
    let size_offset = header.len() + dict_bytes;
    let pos = header.len();
    header.resize(size_offset + size_bytes, 0);
    input.read_exact(&mut header[pos..])?;
    let expected = if size_bytes == 0 {
        None
    } else {
        let mut size = [0; 8];
        size[..size_bytes].copy_from_slice(&header[size_offset..]);
        let size = u64::from_le_bytes(size) + if size_bytes == 2 { 256 } else { 0 };
        if single_segment && size > 8 * 1024 * 1024 {
            return Err(invalid("Zstd window exceeds 8 MiB"));
        }
        Some(size)
    };
    Ok((header, expected))
}

pub(super) fn decode(source: &mut impl Read, sink: &mut impl Write) -> io::Result<u64> {
    let (header, expected) = read_header(source)?;
    let mut decoder =
        StreamingDecoder::new(header.as_slice().chain(&mut *source)).map_err(io::Error::other)?;
    let written = io::copy(&mut decoder, sink)?;
    let (_, frame) = decoder.into_parts();
    if !frame.is_finished() {
        return Err(invalid("incomplete Zstd frame"));
    }
    if let Some(checksum) = frame.get_checksum_from_data() {
        if frame.get_calculated_checksum() != Some(checksum) {
            return Err(invalid("Zstd frame checksum mismatch"));
        }
    }
    if expected.is_some_and(|size| size != written) {
        return Err(invalid("Zstd frame content size mismatch"));
    }
    Ok(written)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
