use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::{Budget, ErrorCode, Throughput};

const MAX_BYTES: u32 = 256 * 1024 * 1024;
pub(super) const CHUNK_BYTES: usize = 64 * 1024;
pub(super) const SCRATCH_PREFIX: &str = ".liskov-performance-";

#[repr(align(65536))]
struct AlignedBuffer([u8; CHUNK_BYTES]);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Observation {
    method: Method,
    bytes: u32,
    #[serde(rename = "writeMBps")]
    write_mbps: Throughput,
    #[serde(rename = "readMBps")]
    read_mbps: Throughput,
    duration_ms: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Method {
    Direct,
    Cached,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum WriteError {
    Edquot,
    Enospc,
}

#[derive(Debug)]
pub(super) struct Failure {
    pub(super) code: ErrorCode,
    pub(super) write_error: Option<WriteError>,
}

impl From<ErrorCode> for Failure {
    fn from(code: ErrorCode) -> Self {
        Self {
            code,
            write_error: None,
        }
    }
}

impl From<io::Error> for Failure {
    fn from(error: io::Error) -> Self {
        ErrorCode::from(error).into()
    }
}

/// Quota and volume-full errors stay distinct from a generic I/O failure so
/// the writable-space observation can name them.
pub(super) fn io_failure(error: io::Error) -> Failure {
    let write_error = match error.raw_os_error() {
        Some(libc::EDQUOT) => Some(WriteError::Edquot),
        Some(libc::ENOSPC) => Some(WriteError::Enospc),
        _ => None,
    };
    Failure {
        code: error.into(),
        write_error,
    }
}

/// Removes a named scratch file if an error returns before the explicit unlink.
struct RemoveOnDrop(PathBuf);

impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

pub(super) trait ScratchFile: Read + Write + Seek {
    fn set_direct(&mut self, enabled: bool) -> io::Result<()>;
    fn sync(&mut self) -> io::Result<()>;
    fn drop_cache(&mut self) -> io::Result<()>;
}

impl ScratchFile for File {
    fn set_direct(&mut self, enabled: bool) -> io::Result<()> {
        let fd = self.as_raw_fd();
        // SAFETY: the descriptor remains live for both fcntl calls.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags == -1 {
            return Err(io::Error::last_os_error());
        }
        let flags = if enabled {
            flags | libc::O_DIRECT
        } else {
            flags & !libc::O_DIRECT
        };
        // SAFETY: F_SETFL takes a valid fd and the new flags by value.
        if unsafe { libc::fcntl(fd, libc::F_SETFL, flags) } == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn sync(&mut self) -> io::Result<()> {
        self.sync_all()
    }

    fn drop_cache(&mut self) -> io::Result<()> {
        // SAFETY: fadvise takes a valid fd, offset, length and advice by value.
        let errno =
            unsafe { libc::posix_fadvise(self.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED) };
        if errno != 0 {
            return Err(io::Error::from_raw_os_error(errno));
        }
        Ok(())
    }
}

fn unsupported_direct(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EINVAL | libc::EOPNOTSUPP | libc::ENOSYS)
    )
}

fn open_scratch(root: &Path) -> Result<File, Failure> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).mode(0o600);
    // O_EXCL keeps the unnamed inode from being linked into the guest, so the
    // measurement never acquires a path. Kernels without O_TMPFILE fail this
    // open and use the named fallback below.
    match options
        .custom_flags(libc::O_TMPFILE | libc::O_EXCL)
        .open(root)
    {
        Ok(file) => return Ok(file),
        Err(error) if unsupported_direct(&error) || error.raw_os_error() == Some(libc::EISDIR) => {}
        Err(error) => return Err(io_failure(error)),
    }

    // Older kernels and some guest filesystems lack O_TMPFILE. Create with
    // O_EXCL, then unlink before writing. The same guest privileges create
    // and remove the name; Drop covers an error between those two calls.
    let mut nonce = [0_u8; 16];
    getrandom::fill(&mut nonce).map_err(|_| ErrorCode::IoFailed)?;
    let scratch = RemoveOnDrop(root.join(format!("{SCRATCH_PREFIX}{}", hex::encode(nonce))));
    let file = options
        .custom_flags(0)
        .create_new(true)
        .open(&scratch.0)
        .map_err(io_failure)?;
    std::fs::remove_file(&scratch.0).map_err(io_failure)?;
    Ok(file)
}

/// Five percent of free space, at most 256 MiB, in whole [`CHUNK_BYTES`].
///
/// A short final `O_DIRECT` write is rejected (`EINVAL`) unless its length
/// is a multiple of the filesystem block. Rounding down keeps every write
/// one full chunk. Zero after rounding is unsupported and opens no file.
pub(super) fn scratch_bytes(available: u64) -> Result<u32, ErrorCode> {
    let raw = (available / 20).min(u64::from(MAX_BYTES));
    let bytes = (raw - raw % (CHUNK_BYTES as u64)) as u32;
    if bytes == 0 {
        Err(ErrorCode::Unsupported)
    } else {
        Ok(bytes)
    }
}

pub(super) fn measure(budget: &Budget<'_>, available: u64) -> Result<Observation, Failure> {
    let bytes = scratch_bytes(available)?;
    let mut buffer = Box::new(AlignedBuffer([0; CHUNK_BYTES]));
    getrandom::fill(&mut buffer.0).map_err(|_| ErrorCode::IoFailed)?;
    budget.check()?;
    let file = open_scratch(Path::new("/"))?;
    measure_file(budget, file, bytes, &mut buffer.0)
}

pub(super) fn measure_file(
    budget: &Budget<'_>,
    mut file: impl ScratchFile,
    bytes: u32,
    buffer: &mut [u8; CHUNK_BYTES],
) -> Result<Observation, Failure> {
    budget.check()?;
    let mut method = match file.set_direct(true) {
        Ok(()) => Method::Direct,
        Err(error) if unsupported_direct(&error) => Method::Cached,
        Err(error) => return Err(error.into()),
    };

    let started = budget.check()?;
    let mut remaining = bytes as usize;
    while remaining > 0 {
        let count = remaining.min(buffer.len());
        let mut offset = 0;
        while offset < count {
            budget.check()?;
            match file.write(&buffer[offset..count]) {
                Ok(0) => return Err(ErrorCode::IoFailed.into()),
                Ok(written) => offset += written,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if method == Method::Direct && unsupported_direct(&error) => {
                    budget.check()?;
                    file.set_direct(false)?;
                    method = Method::Cached;
                }
                Err(error) => return Err(io_failure(error)),
            }
        }
        remaining -= count;
    }
    budget.check()?;
    file.sync().map_err(io_failure)?;
    let write_mbps = Throughput::measure(bytes, budget.check()?.duration_since(started));

    if method == Method::Cached {
        drop_cache(budget, &mut file)?;
    }
    budget.check()?;
    file.rewind()?;
    let mut started = budget.check()?;
    let mut remaining = bytes as usize;
    while remaining > 0 {
        budget.check()?;
        let count = remaining.min(buffer.len());
        match file.read(&mut buffer[..count]) {
            Ok(0) => return Err(ErrorCode::IoFailed.into()),
            Ok(read) => remaining -= read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) if method == Method::Direct && unsupported_direct(&error) => {
                budget.check()?;
                file.set_direct(false)?;
                drop_cache(budget, &mut file)?;
                budget.check()?;
                file.rewind()?;
                method = Method::Cached;
                remaining = bytes as usize;
                started = budget.check()?;
            }
            Err(error) => return Err(error.into()),
        }
    }
    let finished = budget.check()?;
    let duration_ms = budget.elapsed_ms(finished);
    let read_mbps = Throughput::measure(bytes, finished.duration_since(started));
    Ok(Observation {
        method,
        bytes,
        write_mbps,
        read_mbps,
        duration_ms,
    })
}

fn drop_cache(budget: &Budget<'_>, file: &mut impl ScratchFile) -> Result<(), Failure> {
    budget.check()?;
    file.drop_cache().map_err(|error| {
        if unsupported_direct(&error) {
            ErrorCode::Unsupported.into()
        } else {
            error.into()
        }
    })
}
