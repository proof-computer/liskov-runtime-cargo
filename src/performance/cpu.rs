use std::hint::black_box;
use std::thread;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{Budget, ErrorCode, Throughput};

const BYTES: u32 = 64 * 1024 * 1024;
const HASH_CHUNK_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Observation {
    workload: Workload,
    threads: u32,
    #[serde(rename = "singleThreadMBps")]
    single_thread_mbps: Throughput,
    #[serde(rename = "allThreadsMBps")]
    all_threads_mbps: Throughput,
    duration_ms: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Workload {
    #[serde(rename = "sha256-v1")]
    Sha256V1,
}

pub(super) fn measure(budget: &Budget<'_>) -> Result<Observation, ErrorCode> {
    let mut data = Vec::new();
    data.try_reserve_exact(BYTES as usize)
        .map_err(|_| ErrorCode::IoFailed)?;
    data.resize(BYTES as usize, 0xa5);
    let threads = thread::available_parallelism()
        .map_err(ErrorCode::from)?
        .get();
    measure_buffer(budget, &data, threads)
}

pub(super) fn measure_buffer(
    budget: &Budget<'_>,
    data: &[u8],
    threads: usize,
) -> Result<Observation, ErrorCode> {
    if data.is_empty() || threads == 0 {
        return Err(ErrorCode::Unsupported);
    }
    let bytes = u32::try_from(data.len()).map_err(|_| ErrorCode::IoFailed)?;
    let threads = threads.min(data.len());
    let thread_count = u32::try_from(threads).map_err(|_| ErrorCode::IoFailed)?;
    let started = budget.check()?;
    hash(budget, data)?;
    let single_thread_mbps = Throughput::measure(bytes, budget.check()?.duration_since(started));

    let started = budget.check()?;
    thread::scope(|scope| {
        let mut workers = Vec::new();
        let base = data.len() / threads;
        let extra = data.len() % threads;
        let mut remaining = data;
        for index in 0..threads {
            budget.check()?;
            let (slice, rest) = remaining.split_at(base + usize::from(index < extra));
            remaining = rest;
            let worker = thread::Builder::new()
                .spawn_scoped(scope, move || hash(budget, slice))
                .map_err(ErrorCode::from)?;
            workers.push(worker);
        }
        for worker in workers {
            worker.join().map_err(|_| ErrorCode::IoFailed)??;
        }
        Ok::<_, ErrorCode>(())
    })?;
    let all_threads_mbps = Throughput::measure(bytes, budget.check()?.duration_since(started));
    Ok(Observation {
        workload: Workload::Sha256V1,
        threads: thread_count,
        single_thread_mbps,
        all_threads_mbps,
        duration_ms: budget.duration_ms()?,
    })
}

fn hash(budget: &Budget<'_>, data: &[u8]) -> Result<(), ErrorCode> {
    let mut digest = Sha256::new();
    for chunk in data.chunks(HASH_CHUNK_BYTES) {
        budget.check()?;
        digest.update(chunk);
    }
    black_box(digest.finalize());
    Ok(())
}
