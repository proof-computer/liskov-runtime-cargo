use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::disk::{CHUNK_BYTES, ScratchFile, WriteError};
use super::*;
use crate::coverage::CoverageResultV1;
use crate::diagnostics::canonical_json_bytes;

const CATALOG: &[u8] = include_bytes!("../../contracts/processor-performance-v1.json");
const VECTOR: &[u8] = include_bytes!("../../vectors/processor-coverage-performance-v1.json");
/// Logical block ext4 and xfs require of an `O_DIRECT` write length.
const DIRECT_BLOCK_BYTES: usize = 4096;

#[test]
fn owner_catalog_and_signed_vector_match_their_pins() {
    for (bytes, digest) in [
        (
            CATALOG,
            "5e8385694aa012f2bbca1181d80dc4febabddb78ee32fcec881a38654f2f9679",
        ),
        (
            VECTOR,
            "6a800dcb11dcd3e74b7f29b4d3148b674514d025cbd265e9bf37232763d0313c",
        ),
    ] {
        assert_eq!(hex::encode(Sha256::digest(bytes)), digest);
    }
    let vector: Value = serde_json::from_slice(VECTOR).unwrap();
    let result: CoverageResultV1 = serde_json::from_value(vector["result"].clone()).unwrap();
    assert_eq!(
        canonical_json_bytes(&serde_json::to_value(result).unwrap()),
        vector["canonicalSigningPayload"]
            .as_str()
            .unwrap()
            .as_bytes(),
    );
}

struct Clock {
    start: Instant,
    millis: AtomicU64,
}

impl Clock {
    fn new() -> Self {
        Self {
            start: Instant::now(),
            millis: AtomicU64::new(0),
        }
    }

    fn advance(&self, duration: Duration) {
        self.millis
            .fetch_add(duration.as_millis() as u64, Ordering::Relaxed);
    }

    fn now(&self) -> Instant {
        self.start + Duration::from_millis(self.millis.load(Ordering::Relaxed))
    }

    fn budget<'a>(&self, now: &'a (dyn Fn() -> Instant + Sync)) -> Budget<'a> {
        Budget {
            now,
            started: self.start,
            deadline: self.start + LIMIT,
        }
    }
}

struct FakeDisk<'a> {
    clock: &'a Clock,
    content: Cursor<Vec<u8>>,
    direct_error: Option<i32>,
    write_error: Option<i32>,
    fadvise_error: Option<i32>,
    read_direct_error: bool,
    direct: bool,
    cache_dropped: bool,
    synced: bool,
    write_time: Duration,
}

impl<'a> FakeDisk<'a> {
    fn new(clock: &'a Clock) -> Self {
        Self {
            clock,
            content: Cursor::new(Vec::new()),
            direct_error: None,
            write_error: None,
            fadvise_error: None,
            read_direct_error: false,
            direct: false,
            cache_dropped: false,
            synced: false,
            write_time: Duration::from_millis(4),
        }
    }
}

impl Read for FakeDisk<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        assert!(self.synced);
        assert!(self.direct || self.cache_dropped);
        self.clock.advance(Duration::from_millis(2));
        if self.direct && self.read_direct_error {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        self.content.read(out)
    }
}

impl Write for FakeDisk<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.clock.advance(self.write_time);
        if let Some(error) = self.write_error {
            return Err(io::Error::from_raw_os_error(error));
        }
        if self.direct && bytes.len() % DIRECT_BLOCK_BYTES != 0 {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        self.content.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Seek for FakeDisk<'_> {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        self.content.seek(position)
    }
}

impl ScratchFile for FakeDisk<'_> {
    fn set_direct(&mut self, enabled: bool) -> io::Result<()> {
        if enabled {
            if let Some(error) = self.direct_error {
                return Err(io::Error::from_raw_os_error(error));
            }
        }
        self.direct = enabled;
        Ok(())
    }

    fn sync(&mut self) -> io::Result<()> {
        self.clock.advance(Duration::from_millis(2));
        self.synced = true;
        Ok(())
    }

    fn drop_cache(&mut self) -> io::Result<()> {
        assert!(self.synced && !self.direct);
        if let Some(error) = self.fadvise_error {
            return Err(io::Error::from_raw_os_error(error));
        }
        self.cache_dropped = true;
        Ok(())
    }
}

fn observed_disk(fixture: FakeDisk<'_>) -> Result<disk::Observation, disk::Failure> {
    let clock = fixture.clock;
    let now = || clock.now();
    disk::measure_file(&clock.budget(&now), fixture, 4096, &mut [0x45; CHUNK_BYTES])
}

fn json_measurement<T: Serialize>(result: Result<T, ErrorCode>) -> Value {
    serde_json::to_value(Measurement::from(result)).unwrap()
}

#[test]
fn disk_times_write_through_fsync_and_reports_the_actual_read_method() {
    for (setup_error, read_error, method, duration_ms) in [
        (None, false, "direct", 8),
        (Some(libc::EOPNOTSUPP), false, "cached", 8),
        (None, true, "cached", 10),
    ] {
        let clock = Clock::new();
        let mut file = FakeDisk::new(&clock);
        file.direct_error = setup_error;
        file.read_direct_error = read_error;
        let observed = json_measurement(observed_disk(file).map_err(|error| error.code));
        assert_eq!(observed["status"], "observed");
        assert_eq!(observed["method"], method);
        assert_eq!(observed["bytes"], 4096);
        assert_eq!(observed["durationMs"], duration_ms);
        assert_eq!(observed["writeMBps"], json!(4096.0 / 1_000_000.0 / 0.006));
        assert_eq!(observed["readMBps"], json!(4096.0 / 1_000_000.0 / 0.002));
    }
}

#[test]
fn disk_never_claims_cached_if_cache_advice_is_unsupported() {
    let clock = Clock::new();
    let mut file = FakeDisk::new(&clock);
    file.direct_error = Some(libc::EINVAL);
    file.fadvise_error = Some(libc::ENOSYS);
    assert_eq!(
        json_measurement(observed_disk(file).map_err(|error| error.code)),
        json!({"status": "unavailable", "errorCode": "unsupported"}),
    );
}

#[test]
fn quota_or_full_volume_keeps_writable_space_and_fails_disk() {
    for (errno, expected) in [
        (libc::EDQUOT, WriteError::Edquot),
        (libc::ENOSPC, WriteError::Enospc),
    ] {
        let mut space = WritableSpace {
            available_bytes: 80,
            write_error: None,
            duration_ms: 3,
        };
        let disk = apply_disk_outcome(
            &mut space,
            Err(disk::io_failure(std::io::Error::from_raw_os_error(errno))),
        );
        assert_eq!(disk, Err(ErrorCode::IoFailed));
        assert_eq!(space.write_error, Some(expected));
        assert_eq!(space.available_bytes, 80);
        assert_eq!(space.duration_ms, 3);
    }

    let mut space = WritableSpace {
        available_bytes: 80,
        write_error: None,
        duration_ms: 3,
    };
    let disk = apply_disk_outcome(&mut space, Err(ErrorCode::TimedOut.into()));
    assert_eq!(disk, Err(ErrorCode::TimedOut));
    assert_eq!(space.write_error, None);
}

#[test]
fn no_free_bytes_reports_disk_unsupported_without_opening_a_file() {
    let clock = Clock::new();
    let now = || clock.now();
    // 19 rounds to zero before alignment. Just under one chunk of the 5%
    // rule is non-zero until it is rounded down, and still opens nothing.
    for available in [19, 20 * (CHUNK_BYTES as u64) - 1] {
        let failure = disk::measure(&clock.budget(&now), available).unwrap_err();
        assert_eq!(failure.code, ErrorCode::Unsupported);
        assert_eq!(failure.write_error, None);
    }
}

#[test]
fn unaligned_direct_write_is_reported_cached() {
    let clock = Clock::new();
    let now = || clock.now();
    let observed = json_measurement(
        disk::measure_file(
            &clock.budget(&now),
            FakeDisk::new(&clock),
            CHUNK_BYTES as u32 + DIRECT_BLOCK_BYTES as u32 / 8,
            &mut [0x45; CHUNK_BYTES],
        )
        .map_err(|error| error.code),
    );
    assert_eq!(observed["status"], "observed");
    assert_eq!(observed["method"], "cached");
}

#[test]
fn unaligned_available_bytes_still_report_direct() {
    // availableBytes = 1_000_000_000 → 50_000_000, whose last 64 KiB chunk
    // would be 61_568 bytes and not a multiple of 4096.
    let rounded = disk::scratch_bytes(1_000_000_000).unwrap();
    assert_eq!(rounded, 49_938_432);
    assert_eq!(rounded % CHUNK_BYTES as u32, 0);

    let available = 20 * (CHUNK_BYTES as u64 + 512);
    let bytes = disk::scratch_bytes(available).unwrap();
    assert_eq!(bytes, CHUNK_BYTES as u32);
    let clock = Clock::new();
    let now = || clock.now();
    let observed = json_measurement(
        disk::measure_file(
            &clock.budget(&now),
            FakeDisk::new(&clock),
            bytes,
            &mut [0x45; CHUNK_BYTES],
        )
        .map_err(|error| error.code),
    );
    assert_eq!(observed["status"], "observed");
    assert_eq!(observed["method"], "direct");
    assert_eq!(observed["bytes"], bytes);
}

#[test]
fn disk_quota_and_volume_full_preserve_the_specific_write_error() {
    for (errno, expected) in [
        (libc::EDQUOT, WriteError::Edquot),
        (libc::ENOSPC, WriteError::Enospc),
    ] {
        let clock = Clock::new();
        let mut file = FakeDisk::new(&clock);
        file.write_error = Some(errno);
        let failure = observed_disk(file).unwrap_err();
        assert_eq!(failure.code, ErrorCode::IoFailed);
        assert_eq!(failure.write_error, Some(expected));
    }
}

#[test]
fn timed_out_measurements_have_no_observed_fields() {
    let expected = json!({"status": "failed", "errorCode": "timed_out"});
    let clock = Clock::new();
    let mut file = FakeDisk::new(&clock);
    file.write_time = LIMIT;
    assert_eq!(
        json_measurement(observed_disk(file).map_err(|error| error.code)),
        expected
    );

    let clock = Clock::new();
    let now = || {
        clock.advance(LIMIT / 2);
        clock.now()
    };
    assert_eq!(
        json_measurement(cpu::measure_buffer(&clock.budget(&now), &[0xa5; 8], 2)),
        expected
    );

    let clock = Clock::new();
    let now = || clock.now();
    let space = measure_space(&clock.budget(&now), || {
        clock.advance(LIMIT);
        Ok(4096)
    });
    assert_eq!(json_measurement(space), expected);
}

#[test]
fn preserves_zero_space_and_measures_both_cpu_passes() {
    let clock = Clock::new();
    let now = || clock.now();
    let space = measure_space(&clock.budget(&now), || {
        clock.advance(Duration::from_millis(1));
        Ok(0)
    });
    assert_eq!(
        json_measurement(space),
        json!({"status": "observed", "availableBytes": 0, "writeError": null, "durationMs": 1}),
    );

    let now = || {
        clock.advance(Duration::from_millis(1));
        clock.now()
    };
    let observed = json_measurement(cpu::measure_buffer(&clock.budget(&now), &[0xa5; 9], 2));
    assert_eq!(observed["status"], "observed");
    assert_eq!(observed["workload"], "sha256-v1");
    assert_eq!(observed["threads"], 2);
    for field in ["singleThreadMBps", "allThreadsMBps"] {
        assert!(observed[field].as_f64().unwrap() > 0.0);
    }
}

#[test]
fn a_blocking_measurement_does_not_hold_up_the_caller() {
    let (release, blocked) = mpsc::channel::<()>();
    let result = bounded(Instant::now() + Duration::from_millis(25), move |_budget| {
        let _ = blocked.recv();
        Ok::<_, ErrorCode>(())
    });
    drop(release);
    assert_eq!(result, Err(ErrorCode::TimedOut));
}
