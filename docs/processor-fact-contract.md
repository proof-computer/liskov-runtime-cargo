# Dormant processor-fact contract

Release `0.10.20` includes the `cargo-baseline-v1` collector, but does not
activate it. Existing runtime-bootstrap V2 producers omit `processorFacts`, so
the helper performs no processor-fact file reads, bridge signatures, DNS, or
HTTP requests.

## Authorization

`processorFacts` is raw optional data in the authenticated bootstrap response.
The helper removes it immediately, before runtime environment, diagnostics,
logging, access setup, or customer environment construction. It is then parsed
independently as this closed object:

```json
{
  "domain": "proof.liskov.processor-fact-authorization.v1",
  "authorizationId": "bounded-server-id",
  "challenge": "64-lowercase-hex-characters",
  "issuedAtMs": 0,
  "expiresAtMs": 1,
  "profile": "cargo-baseline-v1",
  "catalogDigest": "sha256:<64-lowercase-hex-characters>",
  "helperContractEpoch": 1,
  "expectedHelperVersion": "0.10.20",
  "expectedHelperDigest": "sha256:<64-lowercase-hex-characters>",
  "dueFactKinds": ["cargo_execution_surface.v1"]
}
```

The lifetime is at most five minutes, issuance can be at most 60 seconds in
the future, and for `cargo-baseline-v1` `dueFactKinds` is a non-empty unique
subset of:

- `cargo_android_corroboration.v1`
- `cargo_execution_surface.v1`
- `cargo_control_egress.v1`

A `coverage-hardware-v1` grant names exactly `["coverage_hardware_raw.v1"]`
(see [Coverage hardware profile](#coverage-hardware-profile)). A
`coverage-hardware-v2` grant names exactly `["coverage_hardware_raw.v2"]`
(see [Coverage hardware v2](#coverage-hardware-v2)). A grant that mixes
profiles' kinds, or names an unknown profile, is not a grant.

The catalog digest is SHA-256 over the exact checked-in bytes of the named
profile's catalog:
[`../contracts/cargo-baseline-v1.json`](../contracts/cargo-baseline-v1.json),
[`../contracts/coverage-hardware-v1.json`](../contracts/coverage-hardware-v1.json),
or
[`../contracts/coverage-hardware-v2.json`](../contracts/coverage-hardware-v2.json).
Unknown or malformed data, a stale authorization, an epoch/catalog/version
mismatch, or a mismatch with the bounded streaming hash of `/proc/self/exe`
disables capture without affecting customer execution.

## Collection boundary

Android corroboration follows AOSP's serialized `property_info` routing and
current property-area trie. It opens only `property_info` and up to four exact
context files with `O_NOFOLLOW`; it never enumerates `/dev/__properties__`.
Each file is capped at 1 MiB and the whole read is capped at 4 MiB. Only the
nine catalog fields can be serialized, each as `observed`, `not_present`,
`permission_denied`, `surface_hidden`, `unsupported`, or `parse_error`.

Execution facts contain only the compile-time architecture/word size, page
size, kernel major/minor ABI, `no_new_privs`, the closed seccomp class, and
whether effective capabilities are zero. Raw kernel labels and capability
bitmasks are discarded.

Controlled egress derives the fixed
`GET /api/jobs/processor-facts/egress` URL from authenticated `slipwayUrl`.
One DNS resolution feeds concurrent one-attempt IPv4 and IPv6 HTTPS requests;
the original hostname remains the TLS/SNI authority. No hostname, address,
answer, header, peer, interface, route, proxy setting, cookie, redirect, or
credential can enter the result.

## Signed result

The helper canonically orders only the due facts, hashes their canonical JSON,
and signs `proof.liskov.processor-fact-result.v1` with the deployment Ed25519
bridge key. The unsigned signature input contains:

- authorization id and challenge;
- deployment, job, processor, and runtime-instance binding;
- profile, catalog digest, helper contract epoch, running package version, and
  verified executable digest;
- capture start/completion timestamps; and
- typed facts plus their `sha256:` digest.

The object contains no origin, organization, application identity, customer
value, or inferred hardware name. The canonical signed body is capped at
16 KiB; a body that cannot fit once signed is never signed. It is posted byte-identically at most twice to the fixed
`POST /api/jobs/processor-facts` endpoint. Each attempt is capped at five
seconds and a 4 KiB response. No retry starts after authorization expiry.

`vectors/processor-fact-result-v1.json` pins the signature input. It holds one
unsigned body and the exact canonical bytes that body signs, and the same file
is checked into `liskov-rs` at
`crates/slipway-executor-contracts/vectors/`. Each repository rebuilds the body
from its own types and compares the canonical **string**, so either side
drifting fails its own test. The vector carries no `signature`: the signature
is not part of its own input. A device's egress fact is `{ipv4, ipv6}` and
nothing else; the domain, profile, helper version and capture time around a
stored reading are the server's to state, not the helper's.

The detached worker starts immediately before the first customer-process
spawn, after access setup, and is never restarted with the customer. Spawn,
panic, collection, signing, timeout, and delivery failure are silent and cannot
change customer startup, signals, restarts, exit status, or supervisor wait
behavior.

`liskov-fact-probe` is a feature-gated, non-release binary used only by CI to
exercise observed, hidden, denied, and malformed AArch64 property fixtures
under QEMU/PRoot without external networking. It also takes one live raw
hardware reading through the real file and syscall source, checks that the
kernel, guest uid, `MemTotal` and guest-root readings are observed, runs the
three performance measurements below, checks that no scratch file remains in
the guest root, and sends nothing.

## Coverage hardware profile

`coverage-hardware-v1` (BKLG-20260923-9bhd; ADR-0079 probe amendment;
Q-20260923-z2uc) is a separate, coverage-only profile on the same envelope,
domains, endpoint, five-minute lifetime and 16 KiB cap. Its one kind,
`coverage_hardware_raw.v1`, is the closed raw hardware reading a platform
coverage probe takes. The server mints it only for a canonical
`PlatformCoverage` bootstrap, an allowed application and a pinned helper
version/digest; the helper neither receives nor reports that origin. An
ADR-0072 coverage grant (`factAuthorization`) never authorizes it, and a
baseline grant never reads it. The baseline catalog, its digest and every
baseline and ADR-0072 vector are unchanged.

`liskov-rs` owns the contract. These files are byte copies from its merge
commit `9297d1e928fe62fe5df6b83a9103992436eb21bf` (PR #1097,
BKLG-20260923-mjay), and offline tests pin their SHA-256:

| File | SHA-256 |
| --- | --- |
| `contracts/coverage-hardware-v1.json` (its `catalogDigest`) | `f39caf2456a8d4cbca429f06c5b69d014c47dc76cdcbb0c94bd508a04b89ccb5` |
| `vectors/processor-fact-coverage-hardware-v1.json` | `f35eb94ee1cdee20cb7245cb3e14a708b254c06927d2ca2ab8a742707e375959` |
| `vectors/processor-hardware-raw-v1.json` | `345099f5cad2e7d8ae95ad66412aa6cbfe6a9bae9f20c2ede4b8b9ab0486961b` |

A fixture tree shaped like the Motorola job 174098 readback reproduces the
payload vector exactly, and the unsigned result built from it reproduces the
result vector's canonical signing bytes.

The collector is Rust in the helper, reading through a bounded file and
syscall seam; no shell runs. It opens only:

- `uname` release and machine; `getuid`; `Uid:` and `CapEff:` from
  `/proc/self/status` (the capability bitset is reduced to `none`/`nonzero`);
- controller names from `/proc/self/cgroup`, never their paths;
- `/sys/devices/system/cpu/cpufreq/policyN/{related_cpus, cpuinfo_min_freq,
  cpuinfo_max_freq, scaling_available_frequencies, scaling_governor,
  scaling_driver}`, and for the policy's first cpu `regs/identification/midr_el1`
  and `cpu_capacity`;
- `/sys/devices/system/cpu/cpuN/cache/indexM/{level, type, shared_cpu_list,
  size}`, deduplicated and ordered from each core's private caches outward;
- the twenty closed `/proc/meminfo` lines;
- `/sys/devices/soc0/{family, soc_id}` and
  `/sys/class/kgsl/kgsl-3d0/{gpu_model, max_gpuclk}`;
- `statvfs` of the guest root; and
- `/sys/class/thermal/thermal_zoneN/{type, temp}` in index order.

`/proc/self/mountinfo` is parsed in memory to find two entries: the guest
root's, by the device `stat("/")` reports (under PRoot the kernel's `/` is
Android's system image, not the volume the guest sits on), and `/data`'s, by
mount point. Only the filesystem type (a fuse subtype becomes `fuse`) and the
`inlinecrypt` and `discard` flags leave the parser; no mount source, mount
point or other option can be represented. Serials, `soc0/machine`, current
frequencies, `/proc/mounts`, `/proc/net`, `/dev` and property files are never
opened.

Every file stops at a byte cap (one page for a sysfs attribute) and every list
at its catalog cap: 16 cgroup controllers, 16 policies, 32 frequencies, 64
caches, 128 thermal zones. A missing file is `not_present` and a refused open
is `permission_denied`; they never collapse, and a zero is a value. A thermal
temperature that reads empty or fails is `unread`, and `vbat` stays a raw zone
reading. No retail model, part number or storage interface is inferred, and a
value the server's grammar would refuse (a path, a package name) is
`parse_error` instead of being sent.

A read failure changes only its own reading. It never changes the customer
command, the probe's exit or the baseline facts. A stale, wrong-profile,
wrong-catalog or wrong-helper grant produces no raw read, no signature and no
network call, and a reading too large for the 16 KiB body is never signed or
sent.

## Coverage hardware v2

`coverage-hardware-v2` (BKLG-20261013-hoex; ADR-0079 amendment 2026-10-13) is
the v1 document plus one top-level `android` group of twelve status readings.
It admits exactly `coverage_hardware_raw.v2`, alone. The baseline catalog, its
nine `ANDROID_PROPERTIES`, and the v1 catalog, digest and vectors are
unchanged. A baseline grant does not read or emit `socManufacturer`,
`socModel` or `hardware`.

`liskov-rs` owns the contract. These files are byte copies from its
`origin/main` commit `0231241afee9570b0e5937fb3438e4822be43a58`
(BKLG-20261013-3crb), and offline tests pin their SHA-256:

| File | SHA-256 |
| --- | --- |
| `contracts/coverage-hardware-v2.json` (its `catalogDigest`) | `8eca5810a0ef7cee68ff5ee04018f4c92dc3622351b7c147873370c556033a93` |
| `vectors/processor-fact-coverage-hardware-v2.json` | `673d781db0a397dc7d0e10c5783990cb948982b9fc3087a9c864d14b58365a5e` |
| `vectors/processor-hardware-raw-v2.json` | `f1f2dd463e1578f08fcacd47a574d2fea53b2e0e68b499598aa04f8783b84473` |

The twelve readings use the same property-area reader as the baseline nine,
under a v2-only name list: the nine baseline properties plus
`ro.soc.manufacturer`, `ro.soc.model` and `ro.hardware`. Values use the
baseline property grammar (at most 64 printable ASCII bytes, with the sdk and
date rules only on those two fields) and the `PROP_VALUE_MAX` area bound.
That is stricter than the catalog's 128-byte server decode, which states no
character rule, so the helper can emit `parse_error` for a value the server
would still accept. `FALLBACK_CONTEXTS` is not extended; a property the reader
cannot place keeps its own status. The Motorola job 174098 fixture, with
those twelve properties observed, reproduces the v2 payload vector and the
unsigned result's canonical signing bytes.

## Performance block

`processor-coverage-performance-v1` (ADR-0331 decision 6, BKLG-20261202-ixy6)
is an optional block on the coverage result, not a new processor-fact profile.
The server mints `factAuthorization.performance = {"version": 1}` only when
the coverage authority allows it. Without that key the signed coverage result
is unchanged. A JavaScript target never attaches the block.

`liskov-rs` owns the contract. These files are byte copies from its merge
commit `c4158ed16d2bfd6b879733ba59e29cb21388184b` (PR #2393,
BKLG-20261202-p142), and offline tests pin their SHA-256:

| File | SHA-256 |
| --- | --- |
| `contracts/processor-performance-v1.json` | `5e8385694aa012f2bbca1181d80dc4febabddb78ee32fcec881a38654f2f9679` |
| `vectors/processor-coverage-performance-v1.json` | `6a800dcb11dcd3e74b7f29b4d3148b674514d025cbd265e9bf37232763d0313c` |

When the key is present on a native-image target, the helper measures three
parts after the coverage readings it already takes. Each part stops at 30
seconds. A stop is `failed` with `errorCode` `timed_out` and no measured
fields. Any other catalog error is `failed`, and a missing capability is
`unavailable`. The probe still signs and submits.

- Disk: in the guest root, write `min(256 MiB, 5% of available bytes)`,
  `fsync`, and read it back. `O_DIRECT` reports `method: "direct"` when the
  filesystem accepts it. Otherwise the read follows `posix_fadvise(DONTNEED)`
  and the method is `cached`. If the filesystem accepts neither, the part is
  `unavailable`. The file is removed with the same privileges that created it:
  `O_TMPFILE`, or create-and-unlink when the filesystem has no unnamed
  temporary files.
- CPU: SHA-256 of one fixed 64 MiB buffer (`workload: "sha256-v1"`), once on
  one thread and once split across `available_parallelism()` threads.
- Writable space: `availableBytes` is `statvfs("/")` of the guest root before
  the disk write, the same reading as `coverage_hardware_raw.v1`. `writeError`
  is `edquot` or `enospc` when that write fails with `EDQUOT` or `ENOSPC`
  before it reaches its size, and `null` otherwise. The space part stays
  `observed` in that case and the disk part is `failed`.
