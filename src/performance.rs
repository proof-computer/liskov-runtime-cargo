//! ADR-0331 performance evidence for server-authorized Cargo coverage.

use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::processor_facts::{FileReadFailure, HardwareSource, SystemHardwareSource};

mod cpu;
mod disk;

const VERSION: u16 = 1;
const LIMIT: Duration = Duration::from_secs(30);

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PerformanceCapability {
    version: u16,
}

impl PerformanceCapability {
    pub(crate) fn is_supported(&self) -> bool {
        self.version == VERSION
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProcessorPerformanceV1 {
    version: u16,
    disk: Measurement<disk::Observation>,
    cpu: Measurement<cpu::Observation>,
    writable_space: Measurement<WritableSpace>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "status",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
enum Measurement<T> {
    Observed(T),
    Unavailable { error_code: ErrorCode },
    Failed { error_code: ErrorCode },
}

impl<T> From<Result<T, ErrorCode>> for Measurement<T> {
    fn from(result: Result<T, ErrorCode>) -> Self {
        match result {
            Ok(observed) => Self::Observed(observed),
            Err(error_code @ ErrorCode::Unsupported) => Self::Unavailable { error_code },
            Err(error_code) => Self::Failed { error_code },
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WritableSpace {
    available_bytes: u64,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    write_error: Option<disk::WriteError>,
    duration_ms: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ErrorCode {
    Unsupported,
    PermissionDenied,
    IoFailed,
    TimedOut,
}

impl From<std::io::Error> for ErrorCode {
    fn from(error: std::io::Error) -> Self {
        match error.kind() {
            std::io::ErrorKind::PermissionDenied => Self::PermissionDenied,
            std::io::ErrorKind::Unsupported => Self::Unsupported,
            _ => Self::IoFailed,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "f64", into = "f64")]
struct Throughput(f64);

// Construction excludes NaN and normalizes zero.
impl Eq for Throughput {}

impl TryFrom<f64> for Throughput {
    type Error = &'static str;

    fn try_from(value: f64) -> Result<Self, Self::Error> {
        if !value.is_finite() || value < 0.0 {
            return Err("throughput must be finite and non-negative");
        }
        Ok(Self(if value == 0.0 { 0.0 } else { value }))
    }
}

impl From<Throughput> for f64 {
    fn from(value: Throughput) -> Self {
        value.0
    }
}

impl Throughput {
    fn measure(bytes: u32, elapsed: Duration) -> Self {
        Self(f64::from(bytes) / 1_000_000.0 / elapsed.max(Duration::from_nanos(1)).as_secs_f64())
    }
}

struct Budget<'a> {
    now: &'a (dyn Fn() -> Instant + Sync),
    started: Instant,
    deadline: Instant,
}

impl Budget<'_> {
    fn check(&self) -> Result<Instant, ErrorCode> {
        let now = (self.now)();
        if now >= self.deadline {
            return Err(ErrorCode::TimedOut);
        }
        Ok(now)
    }

    fn duration_ms(&self) -> Result<u32, ErrorCode> {
        Ok(self.elapsed_ms(self.check()?))
    }

    fn elapsed_ms(&self, finished: Instant) -> u32 {
        finished.duration_since(self.started).as_millis() as u32
    }
}

/// A bounded wait keeps an in-flight filesystem syscall from delaying signing.
/// The worker checks the same deadline between operations. If the kernel
/// returns after that deadline, only file cleanup can follow.
fn bounded<T: Send + 'static, E: From<ErrorCode> + Send + 'static>(
    capture_end: Instant,
    run: impl FnOnce(&Budget<'_>) -> Result<T, E> + Send + 'static,
) -> Result<T, E> {
    let started = Instant::now();
    let deadline = (started + LIMIT).min(capture_end);
    if deadline <= started {
        return Err(ErrorCode::TimedOut.into());
    }
    let (send, receive) = mpsc::sync_channel(1);
    thread::Builder::new()
        .spawn(move || {
            let budget = Budget {
                now: &Instant::now,
                started,
                deadline,
            };
            let result = budget.check().map_err(E::from).and_then(|_| run(&budget));
            let _ = send.send(result);
        })
        .map_err(|_| ErrorCode::IoFailed)?;
    let result = receive.recv_timeout(deadline.saturating_duration_since(Instant::now()));
    if Instant::now() >= deadline {
        return Err(ErrorCode::TimedOut.into());
    }
    result.map_err(|error| match error {
        RecvTimeoutError::Timeout => ErrorCode::TimedOut,
        RecvTimeoutError::Disconnected => ErrorCode::IoFailed,
    })?
}

fn read_available_bytes() -> Result<u64, ErrorCode> {
    let reading = SystemHardwareSource
        .guest_root_statvfs()
        .map_err(|error| match error {
            FileReadFailure::PermissionDenied => ErrorCode::PermissionDenied,
            _ => ErrorCode::IoFailed,
        })?;
    reading
        .available_blocks
        .checked_mul(reading.fragment_size)
        .ok_or(ErrorCode::IoFailed)
}

fn measure_space(
    budget: &Budget<'_>,
    read: impl FnOnce() -> Result<u64, ErrorCode>,
) -> Result<WritableSpace, ErrorCode> {
    budget.check()?;
    let available_bytes = read();
    Ok(WritableSpace {
        duration_ms: budget.duration_ms()?,
        available_bytes: available_bytes?,
        write_error: None,
    })
}

/// A quota or full-volume error from the bounded write stays on the space
/// observation taken before that write. The disk part itself is `failed`.
fn apply_disk_outcome(
    space: &mut WritableSpace,
    disk: Result<disk::Observation, disk::Failure>,
) -> Result<disk::Observation, ErrorCode> {
    if let Err(failure) = &disk {
        space.write_error = failure.write_error;
    }
    disk.map_err(|failure| failure.code)
}

pub trait PerformanceSampler {
    fn sample(&self, available_time: Duration) -> ProcessorPerformanceV1;
}

pub(crate) struct SystemPerformanceSampler;

impl PerformanceSampler for SystemPerformanceSampler {
    fn sample(&self, available_time: Duration) -> ProcessorPerformanceV1 {
        capture_until(Instant::now() + available_time)
    }
}

fn capture_until(capture_end: Instant) -> ProcessorPerformanceV1 {
    let mut space = bounded(capture_end, |budget| {
        measure_space(budget, read_available_bytes)
    });
    let disk = match space.as_mut() {
        Ok(space) => {
            let bytes = space.available_bytes;
            let result = bounded(capture_end, move |budget| disk::measure(budget, bytes));
            apply_disk_outcome(space, result)
        }
        Err(code) => Err(*code),
    };
    ProcessorPerformanceV1 {
        version: VERSION,
        disk: disk.into(),
        cpu: bounded(capture_end, cpu::measure).into(),
        writable_space: space.into(),
    }
}

/// The offline AArch64 fact probe crosses the same seam as the coverage producer.
#[cfg(feature = "fact-probe")]
pub fn run_performance_probe_self_test() -> Result<(), &'static str> {
    let result = SystemPerformanceSampler.sample(3 * LIMIT);
    if !matches!(result.writable_space, Measurement::Observed(_)) {
        return Err("writable-space performance measurement failed");
    }
    if !matches!(result.disk, Measurement::Observed(_)) {
        return Err("disk performance measurement failed");
    }
    if !matches!(result.cpu, Measurement::Observed(_)) {
        return Err("CPU performance measurement failed");
    }
    for entry in std::fs::read_dir("/").map_err(|_| "guest root cleanup check failed")? {
        let entry = entry.map_err(|_| "guest root cleanup check failed")?;
        if entry
            .file_name()
            .as_encoded_bytes()
            .starts_with(disk::SCRATCH_PREFIX.as_bytes())
        {
            return Err("disk performance scratch file remained in the guest root");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
