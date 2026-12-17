//! The signer's search (paper of 2026-12-04, §5.2.1 p. 20, §6.1 p. 26, §8.1 p. 34): change the nonce (nSequence,
//! nLockTime) until each position finds a scalar near its challenge 2(z_l - z_(l-1)). The processor search uses one
//! thread for each core. It is portable Rust: sha2 uses the SHA instructions of the processor when it has them (ARMv8
//! on an iPhone, SHA-NI on x86-64) and portable code otherwise.
//!
//! One try computes z_0 and z_1 from stored SHA-256 midstates (the nonce changes only the last block of each
//! preimage), forms d = 2(z_1 - z_0) mod q and looks d up in a sorted table of the 4N windows of position 1.
//! Only a try that passes goes on to the other positions.
//!
//! `search_gpu` gives exactly that first test (`Worker::try_nonce`) to a graphics chip, through a `Proposer`: the
//! GPU helper of a Mac (src/gpu.rs, mac/pqsbgpu.swift, mac/pqsb_search.metal). The GPU only proposes nonces. The
//! processor computes each proposed nonce again with the code of the processor search and accepts nothing else, so
//! a fault of the GPU can lose time but cannot give a wrong spend. A GPU that misses the first solving candidate gives
//! a later nonce: correct, but not the nonce of the processor search. The lock card records the nonce for a restore.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use bitcoin::hashes::{sha512, Hash, HashEngine, Hmac, HmacEngine};

use crate::lock::{derive_scalars, t_bounds, Lock, Solution, Spend, TAG};

use sha2::digest::generic_array::GenericArray;
use crate::num::{self, U256};

const IV: [u32; 8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
const LOCKTIME_BASE: u32 = 500_000_000;
const B_BITS: u32 = 29;
const BLOCK: u64 = 1 << 14;

/// One SHA-256 compression. sha2 0.10 picks SHA-NI (x86-64) or the ARMv8 SHA-2 instructions (Apple Silicon, iPhone)
/// at run time, and portable code when the processor has neither.
#[inline]
fn compress(state: &mut [u32; 8], block: &[u8]) {
    sha2::compress256(state, std::slice::from_ref(GenericArray::from_slice(block)));
}

fn state_bytes(st: &[u32; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..8 { out[i * 4..i * 4 + 4].copy_from_slice(&st[i].to_be_bytes()); }
    out
}

/// The work for one digest: the midstate after the full blocks of the preimage head, and the last block(s).
#[derive(Clone)]
pub struct Plan {
    mid: [u32; 8],
    tail: Vec<u8>,
    /// where nLockTime sits in `tail`
    lt_at: usize,
}

impl Plan {
    pub fn new(head: &[u8]) -> Plan {
        let full = head.len() / 64 * 64;
        let mut mid = IV;
        for blk in head[..full].chunks(64) { compress(&mut mid, blk); }
        let total = head.len() + 8;
        let mut tail = head[full..].to_vec();
        let lt_at = tail.len();
        tail.extend_from_slice(&[0, 0, 0, 0]);
        tail.extend_from_slice(&1u32.to_le_bytes());
        tail.push(0x80);
        while tail.len() % 64 != 56 { tail.push(0); }
        tail.extend_from_slice(&((total as u64) * 8).to_be_bytes());
        Plan { mid, tail, lt_at }
    }

    #[inline]
    pub fn digest(&mut self, locktime: u32) -> U256 {
        self.tail[self.lt_at..self.lt_at + 4].copy_from_slice(&locktime.to_le_bytes());
        let mut st = self.mid;
        for blk in self.tail.chunks(64) { compress(&mut st, blk); }
        let mut second = [0u8; 64];
        second[..32].copy_from_slice(&state_bytes(&st));
        second[32] = 0x80;
        second[62] = 0x01; // 256 bits
        let mut st2 = IV;
        compress(&mut st2, &second);
        num::reduce(&num::from_be(&state_bytes(&st2)))
    }

    /// The plan for a GPU: (where nLockTime starts in the last blocks, the number of last blocks (1 or 2), the
    /// midstate, the last blocks as 32 big-endian words with zero in the place of nLockTime).
    pub fn gpu_words(&self) -> (u32, u32, [u32; 8], [u32; 32]) {
        let mut t = self.tail.clone();
        t[self.lt_at..self.lt_at + 4].copy_from_slice(&[0; 4]);
        let mut tail = [0u32; 32];
        for (i, c) in t.chunks(4).enumerate() { tail[i] = u32::from_be_bytes(c.try_into().unwrap()); }
        (self.lt_at as u32, (self.tail.len() / 64) as u32, self.mid, tail)
    }
}

/// The 4N windows of one length D: d fits (j, e) if t = d + e s_j has |t| in [lo, hi].
pub struct Table {
    starts: Vec<U256>,
    ends: Vec<U256>,
    hits: Vec<(usize, i8)>,
}

impl Table {
    pub fn new(lock: &Lock, d: usize) -> Table { Table::from_scalars(&lock.scalars, d) }

    pub fn from_scalars(scalars: &[U256], d: usize) -> Table {
        let (lo, hi) = t_bounds(d);
        let mut iv: Vec<(U256, U256, usize, i8)> = Vec::new();
        let mut add = |a: U256, b: U256, j: usize, e: i8| {
            // the interval [a, b] modulo q; split it if it wraps
            if a <= b { iv.push((a, b, j, e)); } else { iv.push((a, num::minus_one(&num::Q), j, e)); iv.push((num::ZERO, b, j, e)); }
        };
        for (j, s) in scalars.iter().enumerate() {
            for e in [1i8, -1] {
                let es = if e > 0 { *s } else { num::neg_mod(s) };
                // t = d + es in [lo, hi]          <=> d in [lo - es, hi - es]
                add(num::sub_mod(&lo, &es), num::sub_mod(&hi, &es), j, e);
                // t = d + es in [q - hi, q - lo]  <=> d in [-hi - es, -lo - es]
                add(num::sub_mod(&num::neg_mod(&hi), &es), num::sub_mod(&num::neg_mod(&lo), &es), j, e);
            }
        }
        iv.sort();
        for w in iv.windows(2) {
            assert!(w[0].1 < w[1].0, "two windows overlap; the scalars do not meet the layout");
        }
        Table { starts: iv.iter().map(|x| x.0).collect(), ends: iv.iter().map(|x| x.1).collect(), hits: iv.iter().map(|x| (x.2, x.3)).collect() }
    }

    /// A table of given windows (sorted, no overlap), for the tests of the GPU kernel. The hits are (index, +1).
    pub fn from_windows(w: &[(U256, U256)]) -> Table {
        for x in w.windows(2) { assert!(x[0].0 <= x[0].1 && x[0].1 < x[1].0, "windows must be sorted, with no overlap"); }
        Table { starts: w.iter().map(|x| x.0).collect(), ends: w.iter().map(|x| x.1).collect(), hits: (0..w.len()).map(|i| (i, 1)).collect() }
    }

    #[inline]
    pub fn lookup(&self, d: &U256) -> Option<(usize, i8)> {
        let k = self.starts.partition_point(|s| s <= d);
        if k == 0 { return None; }
        if *d <= self.ends[k - 1] { Some(self.hits[k - 1]) } else { None }
    }

    /// The windows [start, end], sorted.
    pub fn windows(&self) -> Vec<(U256, U256)> { self.starts.iter().zip(&self.ends).map(|(a, b)| (*a, *b)).collect() }

    /// The share of all values d that falls in a window.
    pub fn coverage(&self) -> f64 {
        let f = |a: &U256| a.iter().fold(0f64, |acc, &l| acc * 18_446_744_073_709_551_616.0 + l as f64);
        self.starts.iter().zip(&self.ends).map(|(a, b)| f(&num::plain_sub(b, a)) + 1.0).sum::<f64>() / f(&num::Q)
    }
}

/// The nonce at linear index i = a * 2^29 + b. None if this a gives a sequence that is not allowed.
pub fn nonce_at(start: (u32, u32), i: u64) -> Option<(u32, u32)> {
    let a = i >> B_BITS;
    let b = i & ((1 << B_BITS) - 1);
    let sv = ((start.0 as u64 + a) % (1 << 31)) as u32;
    let seq = 0x8000_0000 | sv;
    if seq >= 0xFFFF_FFFE { return None; }
    let lt = LOCKTIME_BASE + ((start.1 as u64 + b) % (1 << B_BITS)) as u32;
    Some((seq, lt))
}

/// The linear index of a nonce from the start point: the inverse of `nonce_at`. None if (nSequence, nLockTime) is not
/// a nonce of this search: nSequence without bit 31 or 0xFFFFFFFE and up, or nLockTime outside 500,000,000 .. + 2^29.
pub fn nonce_index(start: (u32, u32), seq: u32, lt: u32) -> Option<u64> {
    if seq & 0x8000_0000 == 0 || seq >= 0xFFFF_FFFE || lt < LOCKTIME_BASE || lt - LOCKTIME_BASE >= (1 << B_BITS) { return None; }
    let a = ((seq & 0x7FFF_FFFF) as u64 + (1 << 31) - (start.0 as u64 % (1 << 31))) % (1 << 31);
    let b = ((lt - LOCKTIME_BASE) as u64 + (1 << B_BITS) - (start.1 as u64 % (1 << B_BITS))) % (1 << B_BITS);
    Some((a << B_BITS) | b)
}

/// The secret start point of the search: from the lock key and the template with nSequence = 0, nLockTime = 0.
pub fn start_point(lock_key: &[u8; 64], sp: &Spend) -> (u32, u32) { start_point_in(TAG, lock_key, sp) }

/// `start_point` in a domain (the same domain as the lock key).
pub fn start_point_in(domain: &[u8], lock_key: &[u8; 64], sp: &Spend) -> (u32, u32) {
    let mut tpl = sp.clone();
    tpl.sequence = 0;
    tpl.locktime = 0;
    let th = bitcoin::hashes::sha256::Hash::hash(&tpl.serialize(None)).to_byte_array();
    let mut e = HmacEngine::<sha512::Hash>::new(lock_key);
    e.input(domain);
    e.input(b"\x00nonce\x00");
    e.input(&th);
    let v = Hmac::<sha512::Hash>::from_engine(e).to_byte_array();
    let k0 = u32::from_be_bytes(v[0..4].try_into().unwrap()) % (1 << 31);
    let l0 = u32::from_be_bytes(v[4..8].try_into().unwrap()) % (1 << B_BITS);
    (k0, l0)
}

struct Shared<'a> {
    lock: &'a Lock,
    base: &'a Spend,
    tables: Vec<Table>,
}

/// One table for each position, in order (made once for each length, then cloned).
fn position_tables(lock: &Lock) -> Vec<Table> {
    let mut uniq: Vec<usize> = Vec::new();
    for &d in &lock.layout.d { if !uniq.contains(&d) { uniq.push(d); } }
    let tables_by_d: Vec<(usize, Table)> = uniq.iter().map(|&d| (d, Table::new(lock, d))).collect();
    lock.layout.d.iter().map(|&d| {
        let t = &tables_by_d.iter().find(|x| x.0 == d).unwrap().1;
        Table { starts: t.starts.clone(), ends: t.ends.clone(), hits: t.hits.clone() }
    }).collect()
}

struct Worker<'a> {
    sh: &'a Shared<'a>,
    seq: u32,
    plans: Vec<Plan>,
}

impl<'a> Worker<'a> {
    fn set_sequence(&mut self, seq: u32) {
        if self.seq == seq && !self.plans.is_empty() { return; }
        let mut sp = self.sh.base.clone();
        sp.sequence = seq;
        self.plans = self.sh.lock.cuts.iter().map(|&at| Plan::new(&sp.preimage_head(&self.sh.lock.script[at..]))).collect();
        self.seq = seq;
    }

    /// The hot path: position 1 only.
    #[inline]
    fn try_nonce(&mut self, locktime: u32) -> Option<(usize, i8, U256, U256)> {
        let z0 = self.plans[0].digest(locktime);
        let z1 = self.plans[1].digest(locktime);
        let d = num::sub_mod(&z1, &z0);
        let d = num::add_mod(&d, &d);
        self.sh.tables[0].lookup(&d).map(|(j, e)| (j, e, z0, z1))
    }

    /// The full test of a nonce that passed position 1.
    fn finish(&mut self, locktime: u32, first: (usize, i8), z0: U256, z1: U256) -> Option<Solution> {
        let lock = self.sh.lock;
        let h = lock.layout.h();
        let mut z = vec![z0, z1];
        let mut sol: Solution = vec![first];
        for l in 2..=h {
            z.push(self.plans[l].digest(locktime));
            let d = num::sub_mod(&z[l], &z[l - 1]);
            let d = num::add_mod(&d, &d);
            sol.push(self.sh.tables[l - 1].lookup(&d)?);
        }
        if !lock.accept(&sol) { return None; }
        Some(sol)
    }
}

pub struct Found {
    pub index: u64,
    pub sequence: u32,
    pub locktime: u32,
    pub solution: Solution,
}

pub struct Outcome {
    pub found: Option<Found>,
    pub tries: u64,
    pub seconds: f64,
    pub hits_position1: u64,
}

/// Search from index `from` up (0 for a new search). It returns the solution at the smallest index, so a repeated
/// search gives the same nonce. `stop_after`: give up after this many seconds (None: run until found).
/// `checkpoint`: called about each 20 seconds with an index below which each nonce was tried and failed; a search
/// that was stopped can start again there and gives the same result.
pub fn search(lock: &Lock, base: &Spend, start: (u32, u32), from: u64, threads: usize, stop_after: Option<Duration>,
              progress: bool, k: &crate::lock::Consts, checkpoint: &mut dyn FnMut(u64)) -> Outcome {
    search_cancellable(lock, base, start, from, threads, stop_after, progress, k, checkpoint, None)
}

/// `search`, with a flag that the caller (the phone's UI) sets to stop it. A stopped search returns no solution; it can
/// start again from the last checkpoint.
#[allow(clippy::too_many_arguments)]
pub fn search_cancellable(lock: &Lock, base: &Spend, start: (u32, u32), from: u64, threads: usize, stop_after: Option<Duration>,
              progress: bool, k: &crate::lock::Consts, checkpoint: &mut dyn FnMut(u64), cancel: Option<&AtomicBool>) -> Outcome {
    let sh = Shared { lock, base, tables: position_tables(lock) };
    let first_block = from / BLOCK;
    let next = AtomicU64::new(first_block);
    let best = AtomicU64::new(u64::MAX);
    let nthreads = threads.max(1);
    // the block that each thread works on, or the last block that it finished (u64::MAX: the thread stopped)
    // Start value: the first block. No checkpoint is written until each thread stored a block above it.
    let current: Vec<AtomicU64> = (0..nthreads).map(|_| AtomicU64::new(first_block)).collect();
    let tries = AtomicU64::new(0);
    let hits1 = AtomicU64::new(0);
    let done = AtomicBool::new(false);
    let found: Mutex<Vec<Found>> = Mutex::new(Vec::new());
    let t0 = Instant::now();

    std::thread::scope(|scope| {
        for tn in 0..nthreads {
            let (sh, next, best, tries, hits1, done, found, current) = (&sh, &next, &best, &tries, &hits1, &done, &found, &current);
            scope.spawn(move || {
                let mut w = Worker { sh, seq: 0, plans: Vec::new() };
                loop {
                    if done.load(Ordering::Relaxed) { current[tn].store(u64::MAX, Ordering::SeqCst); break; }
                    let blk = next.fetch_add(1, Ordering::SeqCst);
                    current[tn].store(blk, Ordering::SeqCst);
                    let first = blk * BLOCK;
                    if first >= best.load(Ordering::Relaxed) { break; }
                    let Some((seq, _)) = nonce_at(start, first) else { continue };
                    w.set_sequence(seq);
                    let mut local_hits = 0;
                    let mut n_done = 0;
                    for i in first..first + BLOCK {
                        let (_, lt) = nonce_at(start, i).unwrap();
                        n_done += 1;
                        if let Some((j, e, z0, z1)) = w.try_nonce(lt) {
                            local_hits += 1;
                            if let Some(sol) = w.finish(lt, (j, e), z0, z1) {
                                // the position items must exist (A and B not the point at infinity)
                                let mut sp = base.clone();
                                sp.sequence = seq;
                                sp.locktime = lt;
                                let z = lock.digests(&sp);
                                if sol.iter().enumerate().all(|(l, &(j, e))| lock.position_items(k, &z[l], &z[l + 1], &lock.scalars[j], e).is_some()) {
                                    best.fetch_min(i, Ordering::Relaxed);
                                    found.lock().unwrap().push(Found { index: i, sequence: seq, locktime: lt, solution: sol });
                                    break;
                                }
                            }
                        }
                    }
                    tries.fetch_add(n_done, Ordering::Relaxed);
                    hits1.fetch_add(local_hits, Ordering::Relaxed);
                }
            });
        }
        // the monitor
        let mut last = Instant::now();
        let mut last_cp = Instant::now();
        // about each 20 seconds (a test can set a shorter time)
        let cp_every = Duration::from_secs_f64(std::env::var("PQSB_CHECKPOINT_SECONDS").ok().and_then(|s| s.parse().ok()).unwrap_or(20.0));
        loop {
            std::thread::sleep(Duration::from_millis(50));
            let el = t0.elapsed();
            if let Some(lim) = stop_after { if el >= lim { done.store(true, Ordering::Relaxed); break; } }
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) { done.store(true, Ordering::Relaxed); break; }
            if best.load(Ordering::Relaxed) != u64::MAX { break; }
            if last_cp.elapsed() >= cp_every {
                last_cp = Instant::now();
                // Each block below the lowest block in work is complete: blocks are handed out in rising order, and
                // a thread takes a new block only after it finished its last one. Two reads of `next` around the
                // read of `current` close the gap in which a thread holds a block number that it did not yet store.
                let n1 = next.load(Ordering::SeqCst);
                let low = current.iter().map(|c| c.load(Ordering::SeqCst)).min().unwrap_or(u64::MAX);
                let n2 = next.load(Ordering::SeqCst);
                if n1 == n2 && low != u64::MAX && low > first_block && best.load(Ordering::Relaxed) == u64::MAX {
                    checkpoint(low.min(n1) * BLOCK);
                }
            }
            if progress && last.elapsed() >= Duration::from_secs(10) {
                last = Instant::now();
                let t = tries.load(Ordering::Relaxed);
                eprintln!("  search: {:.1} million tries, {:.2} million tries/s, {:.0} s", t as f64 / 1e6, t as f64 / el.as_secs_f64() / 1e6, el.as_secs_f64());
            }
        }
    });
    let seconds = t0.elapsed().as_secs_f64();
    let mut f = found.into_inner().unwrap();
    f.sort_by_key(|x| x.index);
    Outcome { found: f.into_iter().next(), tries: tries.load(Ordering::Relaxed), seconds, hits_position1: hits1.load(Ordering::Relaxed) }
}

// ------------------------------------------------------------------ the search on a graphics chip (GPU)

/// Where nLockTime starts in the last blocks of z_0 and z_1, and how many last blocks each has. The GPU kernel is
/// compiled for one shape. Each lock of one layout has the same shape: the length of a script code does not depend
/// on the secrets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GpuShape {
    pub lt_at: [u32; 2],
    pub nblk: [u32; 2],
}

/// One stretch of nonces for the GPU: the nonces b = b_from .. b_from + count - 1 of one nSequence value, with
/// nLockTime = 500,000,000 + ((l0 + b) mod 2^29). The midstates and the last blocks of z_0 and z_1 belong to that
/// nSequence value.
#[derive(Clone)]
pub struct GpuJob {
    pub l0: u32,
    pub b_from: u32,
    pub count: u32,
    pub mid: [[u32; 8]; 2],
    pub tail: [[u32; 32]; 2],
}

/// A machine that proposes the nonces that pass position 1: the GPU helper (src/gpu.rs), or a stand-in in a test.
/// The search tests each proposed nonce on the processor and accepts nothing else.
pub trait Proposer {
    /// Compile the kernel for one shape.
    fn set_shape(&mut self, shape: &GpuShape) -> Result<(), String>;
    /// The windows of position 1, sorted, with no overlap. They are secret for a real lock.
    fn set_table(&mut self, windows: &[(U256, U256)]) -> Result<(), String>;
    /// The nonces of one GPU dispatch that the next job uses: the job is cut into dispatches of this size (the last
    /// one can be smaller). The GPU check uses it to cover several full dispatches.
    fn dispatch_size(&self) -> u32;
    /// The nonces b of the job at which d = 2(z_1 - z_0) falls in a window, in rising order.
    fn run(&mut self, job: &GpuJob) -> Result<Vec<u32>, String>;
}

/// The shape of a lock (the same for each nSequence and each lock of the layout).
pub fn lock_shape(lock: &Lock, base: &Spend) -> GpuShape {
    let mut sp = base.clone();
    sp.sequence = 0x8000_0000;
    gpu_shape(&lock.cuts[..2].iter().map(|&at| Plan::new(&sp.preimage_head(&lock.script[at..]))).collect::<Vec<_>>())
}

pub fn gpu_shape(plans: &[Plan]) -> GpuShape {
    let (a0, n0, _, _) = plans[0].gpu_words();
    let (a1, n1, _, _) = plans[1].gpu_words();
    GpuShape { lt_at: [a0, a1], nblk: [n0, n1] }
}

pub fn gpu_job(plans: &[Plan], l0: u32, b_from: u32, count: u32) -> GpuJob {
    let (_, _, m0, t0) = plans[0].gpu_words();
    let (_, _, m1, t1) = plans[1].gpu_words();
    GpuJob { l0, b_from, count, mid: [m0, m1], tail: [t0, t1] }
}

/// nLockTime of nonce b in a stretch that starts at l0 (as `nonce_at`).
pub fn locktime_at(l0: u32, b: u32) -> u32 { LOCKTIME_BASE + ((l0 as u64 + b as u64) % (1 << B_BITS)) as u32 }

/// The kernel's work on the processor, from the words of a shape and a job alone (what a GPU gets): for each nonce
/// b of the job, nLockTime goes into the last blocks at `lt_at`, the blocks run from the midstate, the second SHA-256
/// and the reduction follow, and b is a candidate if d = 2(z_1 - z_0) falls in a window of `table`. The same list as
/// `cpu_candidates`; a reference for a GPU kernel, and a stand-in proposer in tests.
pub fn job_candidates_cpu(shape: &GpuShape, table: &Table, job: &GpuJob) -> Vec<u32> {
    let z = |k: usize, lt: u32| -> U256 {
        let mut bytes: Vec<u8> = job.tail[k].iter().flat_map(|w| w.to_be_bytes()).collect();
        bytes.truncate(shape.nblk[k] as usize * 64);
        let at = shape.lt_at[k] as usize;
        bytes[at..at + 4].copy_from_slice(&lt.to_le_bytes());
        let mut st = job.mid[k];
        for blk in bytes.chunks(64) { compress(&mut st, blk); }
        let mut second = [0u8; 64];
        second[..32].copy_from_slice(&state_bytes(&st));
        second[32] = 0x80;
        second[62] = 0x01;
        let mut st2 = IV;
        compress(&mut st2, &second);
        num::reduce(&num::from_be(&state_bytes(&st2)))
    };
    (job.b_from..job.b_from + job.count).filter(|&b| {
        let lt = locktime_at(job.l0, b);
        let d = num::sub_mod(&z(1, lt), &z(0, lt));
        table.lookup(&num::add_mod(&d, &d)).is_some()
    }).collect()
}

/// The candidates of a stretch on the processor: the test of `Worker::try_nonce`, with the code of the processor
/// search. The GPU must give exactly these.
pub fn cpu_candidates(plans: &mut [Plan], table: &Table, l0: u32, b_from: u32, count: u32) -> Vec<u32> {
    (b_from..b_from + count).filter(|&b| {
        let lt = locktime_at(l0, b);
        let z0 = plans[0].digest(lt);
        let z1 = plans[1].digest(lt);
        let d = num::sub_mod(&z1, &z0);
        table.lookup(&num::add_mod(&d, &d)).is_some()
    }).collect()
}

/// The candidates of a stretch on the processor, on `threads` threads: the same list as `cpu_candidates`.
pub fn cpu_candidates_par(plans: &[Plan], table: &Table, l0: u32, b_from: u32, count: u32, threads: usize) -> Vec<u32> {
    let t = threads.clamp(1, 64) as u32;
    let chunk = count.div_ceil(t);
    std::thread::scope(|s| {
        let hs: Vec<_> = (0..t).map(|k| {
            let mut p = plans.to_vec();
            s.spawn(move || {
                let (a, b) = ((k * chunk).min(count), ((k + 1) * chunk).min(count));
                cpu_candidates(&mut p, table, l0, b_from + a, b - a)
            })
        }).collect();
        hs.into_iter().flat_map(|h| h.join().unwrap()).collect()
    })
}

/// The nonces of the GPU check at least.
pub const CHECK_TRIES: u32 = 1 << 18;
/// The GPU check covers at least this many full dispatches of the size that the next search job uses. So it also
/// compares the large dispatches, and the helper's path with two dispatches in flight, with the processor.
pub const CHECK_DISPATCHES: u32 = 4;
/// The length of the windows of the GPU check: about one nonce in 400 is a candidate.
pub const CHECK_LENGTH: usize = 58;

/// The nonces of the next GPU check: CHECK_DISPATCHES dispatches of the present size, and at least CHECK_TRIES.
pub fn check_count(gpu: &dyn Proposer) -> u32 {
    (CHECK_DISPATCHES as u64 * gpu.dispatch_size().max(1) as u64).clamp(CHECK_TRIES as u64, 1 << 27) as u32
}

/// What a GPU check compared.
#[derive(Clone, Copy, Debug)]
pub struct CheckResult {
    /// The candidates, each one equal to the processor's
    pub candidates: usize,
    /// The nonces of the check
    pub nonces: u32,
    /// The nonces of one dispatch in the check
    pub dispatch: u32,
}
/// A new GPU check after this time.
const CHECK_EVERY: Duration = Duration::from_secs(600);
/// A job takes about this time.
const JOB_SECONDS: f64 = 1.0;
/// The expected candidates of one job at most (the helper holds 65,536 in one dispatch).
const HITS_PER_JOB: f64 = 2000.0;

/// The windows of the GPU check: from public scalars (a fixed key), never from the secrets of a lock.
pub fn check_table(n: usize) -> Table { Table::from_scalars(&derive_scalars(&[0x5a; 64], n), CHECK_LENGTH) }

/// The GPU check: on `check_count` nonces of these plans from b_from on (moved down if they pass the end of the 2^29
/// nonces of one nSequence value), with the public windows of `check_table`, the GPU must give exactly the
/// candidates of the processor. The check is one job of CHECK_DISPATCHES full dispatches or more. It leaves the
/// check windows in the GPU: the caller sends the windows of the search after it.
pub fn gpu_check(gpu: &mut dyn Proposer, plans: &[Plan], l0: u32, b_from: u32, n: usize, threads: usize) -> Result<CheckResult, String> {
    let t = check_table(n);
    let (count, dispatch) = (check_count(gpu), gpu.dispatch_size());
    let b_from = b_from.min((1 << B_BITS) - count);
    gpu.set_table(&t.windows())?;
    let got = gpu.run(&gpu_job(plans, l0, b_from, count))?;
    let want = cpu_candidates_par(plans, &t, l0, b_from, count, threads);
    if got != want {
        let (g, w): (std::collections::BTreeSet<u32>, std::collections::BTreeSet<u32>) = (got.iter().copied().collect(), want.iter().copied().collect());
        return Err(format!("the GPU check failed: on {count} nonces ({} dispatches of {dispatch}) the GPU gave {} candidates and the processor {} ({} missing, {} not correct)",
                           count.div_ceil(dispatch.max(1)), got.len(), want.len(), w.difference(&g).count(), g.difference(&w).count()));
    }
    if want.is_empty() { return Err("the GPU check had no candidate, so it tests nothing".into()); }
    Ok(CheckResult { candidates: want.len(), nonces: count, dispatch })
}

/// The GPU check before a search: the kernel for the shape of this lock, and the check with the plans of nonce 0
/// of this spend. Returns what the check compared, and the shape.
pub fn gpu_check_spend(gpu: &mut dyn Proposer, lock: &Lock, base: &Spend, start: (u32, u32), threads: usize) -> Result<(CheckResult, GpuShape), String> {
    let (seq, _) = nonce_at(start, 0).ok_or("the start point gives no allowed nSequence")?;
    let mut sp = base.clone();
    sp.sequence = seq;
    let plans: Vec<Plan> = lock.cuts[..2].iter().map(|&at| Plan::new(&sp.preimage_head(&lock.script[at..]))).collect();
    let shape = gpu_shape(&plans);
    gpu.set_shape(&shape)?;
    Ok((gpu_check(gpu, &plans, start.1, 0, lock.layout.n, threads)?, shape))
}

pub struct GpuStats {
    /// Candidates of the last GPU check (each one equal to the processor's)
    pub check_candidates: usize,
    /// Nonces of the last GPU check, and the nonces of one of its dispatches
    pub check_nonces: u32,
    pub check_dispatch: u32,
    /// GPU checks that passed
    pub checks: u32,
    /// Nonces that solved the lock (more than one only with `keep_going`)
    pub solutions: u64,
}

/// The GPU stopped or gave a wrong result. Each nonce below `next` was tried.
pub struct GpuFault {
    pub reason: String,
    pub next: u64,
    pub tries: u64,
    pub seconds: f64,
}

/// The search of `search`, with position 1 on the GPU. The same start, the same order of nonces, and the same
/// checkpoints, so a search can move between the GPU and the processor. With a correct GPU it returns the nonce of
/// `search`. A GPU that misses a candidate, and passes each GPU check, gives a LATER nonce with no warning: the
/// processor tests that nonce in full, so the spend is correct, but a processor search of the same transaction finds
/// the earlier nonce. That is why the lock card records the nonce, and a restore uses it (`--nonce`). A GPU that
/// proposes a wrong nonce stops the search with a `GpuFault`. Before the first job, and again each 10 minutes, it runs
/// the GPU check with the plans of the search (and public windows). `threads`: the processor threads of the check.
/// `keep_going` (bench only): count the solutions and search on until `stop_after`.
#[allow(clippy::too_many_arguments)]
pub fn search_gpu(lock: &Lock, base: &Spend, start: (u32, u32), from: u64, stop_after: Option<Duration>, progress: bool, keep_going: bool,
                  threads: usize, k: &crate::lock::Consts, checkpoint: &mut dyn FnMut(u64), gpu: &mut dyn Proposer) -> Result<(Outcome, GpuStats), GpuFault> {
    let t0 = Instant::now();
    let sh = Shared { lock, base, tables: position_tables(lock) };
    let windows = sh.tables[0].windows();
    let max_by_hits = (HITS_PER_JOB / sh.tables[0].coverage().max(1e-300)).clamp(1.0, (1u64 << B_BITS) as f64) as u64;
    let mut w = Worker { sh: &sh, seq: 0, plans: Vec::new() };
    let mut st = GpuStats { check_candidates: 0, check_nonces: 0, check_dispatch: 0, checks: 0, solutions: 0 };
    let (mut i, mut tries, mut hits1) = (from, 0u64, 0u64);
    let mut found: Option<Found> = None;
    let mut shape: Option<GpuShape> = None;
    let mut size: u64 = 1 << 22;
    let cp_every = Duration::from_secs_f64(std::env::var("PQSB_CHECKPOINT_SECONDS").ok().and_then(|s| s.parse().ok()).unwrap_or(20.0));
    let (mut last_cp, mut last_pr, mut last_check) = (Instant::now(), Instant::now(), Instant::now());
    let fault = |reason: String, next: u64, tries: u64| GpuFault { reason, next, tries, seconds: t0.elapsed().as_secs_f64() };
    loop {
        if let Some(lim) = stop_after { if t0.elapsed() >= lim { break; } }
        let a = i >> B_BITS;
        let b = (i & ((1 << B_BITS) - 1)) as u32;
        let Some((seq, _)) = nonce_at(start, i) else { i = (a + 1) << B_BITS; continue };
        w.set_sequence(seq);
        let now_shape = gpu_shape(&w.plans);
        if shape != Some(now_shape) || last_check.elapsed() >= CHECK_EVERY {
            if shape != Some(now_shape) { gpu.set_shape(&now_shape).map_err(|e| fault(e, i, tries))?; }
            let c = gpu_check(gpu, &w.plans, start.1, b, lock.layout.n, threads).map_err(|e| fault(e, i, tries))?;
            (st.check_candidates, st.check_nonces, st.check_dispatch) = (c.candidates, c.nonces, c.dispatch);
            st.checks += 1;
            gpu.set_table(&windows).map_err(|e| fault(e, i, tries))?;
            shape = Some(now_shape);
            last_check = Instant::now();
        }
        let count = size.min((1u64 << B_BITS) - b as u64).min(max_by_hits) as u32;
        let js = Instant::now();
        let got = gpu.run(&gpu_job(&w.plans, start.1, b, count)).map_err(|e| fault(e, i, tries))?;
        let mut prev: Option<u32> = None;
        for &c in &got {
            if c < b || c - b >= count || prev.is_some_and(|p| c <= p) {
                return Err(fault(format!("the GPU gave nonce {c}, outside its job or out of order"), i, tries));
            }
            prev = Some(c);
            let ii = (a << B_BITS) | c as u64;
            let lt = locktime_at(start.1, c);
            // the processor computes z_0, z_1 and the lookup again
            let Some((j, e, z0, z1)) = w.try_nonce(lt) else {
                return Err(fault(format!("the GPU proposed nonce {ii}, and the processor finds that it does not pass position 1: the GPU results are not correct"), i, tries));
            };
            hits1 += 1;
            if let Some(sol) = w.finish(lt, (j, e), z0, z1) {
                let mut sp = base.clone();
                sp.sequence = seq;
                sp.locktime = lt;
                let z = lock.digests(&sp);
                if sol.iter().enumerate().all(|(l, &(j, e))| lock.position_items(k, &z[l], &z[l + 1], &lock.scalars[j], e).is_some()) {
                    st.solutions += 1;
                    if found.is_none() { found = Some(Found { index: ii, sequence: seq, locktime: lt, solution: sol }); }
                    if !keep_going { break; }
                }
            }
        }
        tries += count as u64;
        i += count as u64;
        if found.is_some() && !keep_going { break; }
        let el = js.elapsed().as_secs_f64();
        if el > 0.0 { size = ((count as f64 / el * JOB_SECONDS) as u64).clamp(1 << 16, 1 << B_BITS); }
        if found.is_none() && last_cp.elapsed() >= cp_every {
            last_cp = Instant::now();
            checkpoint(i);
        }
        if progress && last_pr.elapsed() >= Duration::from_secs(10) {
            last_pr = Instant::now();
            let s = t0.elapsed().as_secs_f64();
            eprintln!("  search (GPU): {:.1} million tries, {:.2} million tries/s, {:.0} s", tries as f64 / 1e6, tries as f64 / s / 1e6, s);
        }
    }
    let seconds = t0.elapsed().as_secs_f64();
    Ok((Outcome { found, tries, seconds, hits_position1: hits1 }, st))
}
