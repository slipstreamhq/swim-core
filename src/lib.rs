//! Pure-Rust, runtime-agnostic `#![no_std]` + `alloc` sans-IO SWIM gossip
//! membership, Hayashibara Phi-accrual failure detection, and monotonic
//! epoch quarantine table.
//!
//! Strictly separates **advisory liveness** (`Alive <-> Suspect <-> Unreachable`,
//! reversible via SWIM + Phi-accrual) from **authoritative quarantine / `Down`**
//! (`Quarantined`, irreversible and monotonic per `(node_id, node_epoch)`):
//! - In CP mode ([`DowningPolicy::Manual`]), SWIM + Phi-accrual never unilaterally
//!   quarantines nodes; an external quorum authority (such as Raft) or operator
//!   commits quarantine via [`SwimMembership::quarantine_node`].
//! - In dev / AP mode ([`DowningPolicy::UnreachableTimeout`]), peers that stay
//!   continuously unreachable past the configured grace duration transition into
//!   the monotonic [`QuarantineTable`] automatically.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]
#![cfg_attr(doc, deny(rustdoc::broken_intra_doc_links))]

extern crate alloc;
#[cfg(test)]
extern crate std;

use alloc::{
    collections::{BTreeMap, VecDeque},
    vec::Vec,
};
use core::{fmt, net::SocketAddr, time::Duration};

/// Hard maximum number of member records carried in a single gossip digest frame.
pub const MAX_GOSSIP_DIGEST_MEMBERS: usize = 64;

/// Default maximum number of quarantined `(node_id, node_epoch)` records retained.
pub const DEFAULT_MAX_QUARANTINE_ENTRIES: usize = 4096;

/// Monotonic nanosecond timestamp for deterministic `#![no_std]` execution.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Instant(pub u64);

impl Instant {
    /// Zero instant at epoch start.
    pub const ZERO: Self = Self(0);

    /// Constructs an [`Instant`] from nanoseconds.
    #[inline]
    #[must_use]
    pub const fn from_nanos(nanos: u64) -> Self {
        Self(nanos)
    }

    /// Constructs an [`Instant`] from milliseconds.
    #[inline]
    #[must_use]
    pub const fn from_millis(millis: u64) -> Self {
        Self(millis.saturating_mul(1_000_000))
    }

    /// Returns the raw nanosecond value.
    #[inline]
    #[must_use]
    pub const fn as_nanos(self) -> u64 {
        self.0
    }

    /// Advances this instant by `duration`, saturating at `u64::MAX` nanoseconds.
    #[inline]
    #[must_use]
    pub fn saturating_add(self, duration: Duration) -> Self {
        let add = u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX);
        Self(self.0.saturating_add(add))
    }

    /// Returns the elapsed [`Duration`] since `earlier`, or [`Duration::ZERO`] if
    /// `earlier` is after `self`.
    #[inline]
    #[must_use]
    pub const fn saturating_duration_since(self, earlier: Self) -> Duration {
        Duration::from_nanos(self.0.saturating_sub(earlier.0))
    }
}

/// Configuration for [`PhiAccrualDetector`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PhiAccrualConfig {
    /// Suspicion threshold `phi` above which a peer is considered unreachable (default `8.0`).
    pub threshold: f64,
    /// Maximum number of recent inter-arrival heartbeat intervals retained (default `64`).
    pub max_sample_size: usize,
    /// Floor on sample standard deviation preventing false positives on steady LANs.
    pub min_std_deviation: Duration,
    /// Grace pause added to heartbeat intervals before suspicion climbs.
    pub acceptable_heartbeat_pause: Duration,
    /// Initial synthetic inter-arrival estimate used before the second heartbeat arrives.
    pub first_heartbeat_estimate: Duration,
}

impl Default for PhiAccrualConfig {
    fn default() -> Self {
        Self {
            threshold: 8.0,
            max_sample_size: 64,
            min_std_deviation: Duration::from_millis(50),
            acceptable_heartbeat_pause: Duration::from_millis(100),
            first_heartbeat_estimate: Duration::from_millis(250),
        }
    }
}

/// Pure `#![no_std]` Hayashibara Phi-accrual failure detector using a bounded
/// sliding window of inter-arrival heartbeat intervals.
#[derive(Clone, Debug)]
pub struct PhiAccrualDetector {
    config: PhiAccrualConfig,
    intervals_ms: VecDeque<f64>,
    sum_ms: f64,
    sum_sq_ms: f64,
    last_heartbeat: Option<Instant>,
}

impl PhiAccrualDetector {
    /// Creates a new detector seeded with `config`.
    #[must_use]
    pub fn new(config: PhiAccrualConfig) -> Self {
        let mut sanitized = config;
        if !sanitized.threshold.is_finite() || sanitized.threshold <= 0.0 {
            sanitized.threshold = 8.0;
        }
        sanitized.max_sample_size = sanitized.max_sample_size.max(2);
        let mut detector = Self {
            config: sanitized,
            intervals_ms: VecDeque::with_capacity(sanitized.max_sample_size.min(64)),
            sum_ms: 0.0,
            sum_sq_ms: 0.0,
            last_heartbeat: None,
        };
        let first_ms = duration_to_ms(sanitized.first_heartbeat_estimate).max(1.0);
        let std_ms = (first_ms / 4.0).max(duration_to_ms(sanitized.min_std_deviation));
        detector.push_sample((first_ms - std_ms).max(1.0));
        detector.push_sample(first_ms + std_ms);
        detector
    }

    /// Returns the detector configuration.
    #[inline]
    #[must_use]
    pub const fn config(&self) -> PhiAccrualConfig {
        self.config
    }

    /// Returns the timestamp of the last recorded heartbeat, if any.
    #[inline]
    #[must_use]
    pub const fn last_heartbeat(&self) -> Option<Instant> {
        self.last_heartbeat
    }

    /// Records a heartbeat arrival at `now`, updating the sliding arrival window.
    pub fn heartbeat(&mut self, now: Instant) {
        if let Some(prev) = self.last_heartbeat {
            let delta = now.saturating_duration_since(prev);
            let ms = duration_to_ms(delta);
            if ms.is_finite() && ms > 0.0 {
                self.push_sample(ms);
            }
        }
        self.last_heartbeat = Some(now);
    }

    /// Computes the current suspicion value `phi` at timestamp `now`.
    ///
    /// Returns `0.0` if no heartbeat has been observed yet or if `now` is within
    /// `acceptable_heartbeat_pause` of the last heartbeat.
    #[must_use]
    pub fn phi(&self, now: Instant) -> f64 {
        let Some(last) = self.last_heartbeat else {
            return 0.0;
        };
        let elapsed_ms = duration_to_ms(now.saturating_duration_since(last));
        let pause_ms = duration_to_ms(self.config.acceptable_heartbeat_pause);
        if elapsed_ms <= pause_ms {
            return 0.0;
        }
        let mean = self.mean_ms();
        let std_dev = self.std_dev_ms(mean);
        let y = (elapsed_ms - (mean + pause_ms)) / std_dev;
        if y >= 35.0 {
            return 300.0;
        }
        let e = exp_approx(-y * (1.5976 + 0.070566 * y * y));
        let p_later = if y > 0.0 {
            e / (1.0 + e)
        } else {
            1.0 - 1.0 / (1.0 + e)
        };
        if p_later <= 1e-300 {
            300.0
        } else if p_later >= 1.0 {
            0.0
        } else {
            let phi = -log10_approx(p_later);
            if phi.is_finite() && phi > 0.0 {
                phi
            } else {
                0.0
            }
        }
    }

    /// Returns `true` if `phi(now) < config.threshold` (peer considered available).
    #[inline]
    #[must_use]
    pub fn is_available(&self, now: Instant) -> bool {
        self.phi(now) < self.config.threshold
    }

    fn push_sample(&mut self, sample_ms: f64) {
        if self.intervals_ms.len() >= self.config.max_sample_size
            && let Some(old) = self.intervals_ms.pop_front()
        {
            self.sum_ms -= old;
            self.sum_sq_ms -= old * old;
        }
        self.intervals_ms.push_back(sample_ms);
        self.sum_ms += sample_ms;
        self.sum_sq_ms += sample_ms * sample_ms;
        if self.intervals_ms.len() == self.config.max_sample_size {
            let mut sum = 0.0;
            let mut sum_sq = 0.0;
            for &v in &self.intervals_ms {
                sum += v;
                sum_sq += v * v;
            }
            self.sum_ms = sum;
            self.sum_sq_ms = sum_sq;
        }
    }

    fn mean_ms(&self) -> f64 {
        let n = self.intervals_ms.len() as f64;
        if n == 0.0 {
            duration_to_ms(self.config.first_heartbeat_estimate).max(1.0)
        } else {
            (self.sum_ms / n).max(1.0)
        }
    }

    fn std_dev_ms(&self, mean: f64) -> f64 {
        let n = self.intervals_ms.len() as f64;
        let min_std = duration_to_ms(self.config.min_std_deviation).max(1.0);
        if n <= 1.0 {
            return min_std;
        }
        let variance = (self.sum_sq_ms / n) - (mean * mean);
        if variance <= 0.0 || !variance.is_finite() {
            min_std
        } else {
            sqrt_approx(variance).max(min_std)
        }
    }
}

#[inline]
fn duration_to_ms(d: Duration) -> f64 {
    (d.as_secs() as f64) * 1000.0 + (d.subsec_nanos() as f64) * 1e-6
}

fn sqrt_approx(x: f64) -> f64 {
    if x <= 0.0 || !x.is_finite() {
        return 0.0;
    }
    let bits = x.to_bits();
    let mut g = f64::from_bits((bits >> 1) + (0x3ff0_0000_0000_0000u64 >> 1));
    for _ in 0..6 {
        g = 0.5 * (g + x / g);
    }
    g
}

fn exp_approx(x: f64) -> f64 {
    const LN2: f64 = core::f64::consts::LN_2;
    if !x.is_finite() {
        return if x.is_sign_positive() {
            f64::INFINITY
        } else {
            0.0
        };
    }
    if x < -708.0 {
        return 0.0;
    }
    if x > 709.0 {
        return f64::INFINITY;
    }
    let k = if x >= 0.0 {
        (x / LN2 + 0.5) as i64
    } else {
        (x / LN2 - 0.5) as i64
    };
    let r = x - (k as f64) * LN2;
    let mut term = 1.0;
    let mut sum = 1.0;
    let mut i = 1.0;
    while i <= 14.0 {
        term *= r / i;
        sum += term;
        i += 1.0;
    }
    scale_pow2(sum, k as i32)
}

fn log10_approx(x: f64) -> f64 {
    if x <= 0.0 || !x.is_finite() {
        return f64::NEG_INFINITY;
    }
    let bits = x.to_bits();
    let exp_biased = ((bits >> 52) & 0x7ff) as i32;
    let exp = exp_biased - 1023;
    let mantissa = f64::from_bits((bits & 0x000f_ffff_ffff_ffffu64) | 0x3ff0_0000_0000_0000u64);
    let t = (mantissa - 1.0) / (mantissa + 1.0);
    let t2 = t * t;
    let mut pow = t;
    let mut acc = 0.0;
    let mut k = 1.0;
    while k <= 19.0 {
        acc += pow / k;
        pow *= t2;
        k += 2.0;
    }
    let ln_x = 2.0 * acc + (exp as f64) * core::f64::consts::LN_2;
    ln_x * core::f64::consts::LOG10_E
}

fn scale_pow2(val: f64, exp: i32) -> f64 {
    if exp >= 1024 {
        return f64::INFINITY;
    }
    if exp <= -1022 {
        let mut v = val;
        let mut remaining = exp;
        while remaining < -512 {
            v *= f64::from_bits(((1023i64 - 512) as u64) << 52);
            remaining += 512;
        }
        return v * f64::from_bits(((1023i64 + i64::from(remaining)) as u64) << 52);
    }
    let factor = f64::from_bits(((1023i64 + i64::from(exp)) as u64) << 52);
    val * factor
}

/// Lifecycle status of a cluster member in SWIM gossip.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum MemberStatus {
    /// Node is healthy and responding to probes.
    Alive = 0,
    /// Node missed a direct probe and is under indirect SWIM verification.
    Suspect = 1,
    /// Node exceeded Phi-accrual suspicion or SWIM probe window (advisory, reversible).
    Unreachable = 2,
    /// Node incarnation `(node_id, node_epoch)` is permanently fenced/down.
    Quarantined = 3,
}

impl MemberStatus {
    /// Converts a raw wire discriminant into a [`MemberStatus`].
    #[must_use]
    pub const fn from_u8(val: u8) -> Option<Self> {
        match val {
            0 => Some(Self::Alive),
            1 => Some(Self::Suspect),
            2 => Some(Self::Unreachable),
            3 => Some(Self::Quarantined),
            _ => None,
        }
    }

    const fn severity_rank(self) -> u8 {
        self as u8
    }
}

/// Gossiped cluster member state record exchanged in SWIM `Ping`/`Ack` frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MemberRecord<N = u32, M = ()> {
    /// Cluster node identifier.
    pub node_id: N,
    /// Monotonic boot incarnation of this node.
    pub node_epoch: u64,
    /// Routable listening socket address of this node.
    pub addr: SocketAddr,
    /// Application-defined peer metadata (for example shard count, rack ID, or `()`).
    pub meta: M,
    /// Current SWIM status.
    pub status: MemberStatus,
    /// Monotonic SWIM incarnation number for refuting false suspicions.
    pub incarnation: u64,
}

/// Authority policy controlling how an `Unreachable` peer transitions to
/// permanent monotonic [`MemberStatus::Quarantined`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DowningPolicy {
    /// Never auto-quarantine from gossip/Phi-accrual alone (CP default; quarantine
    /// is committed explicitly by an operator or consensus authority such as Raft).
    #[default]
    Manual,
    /// Automatically quarantine a peer incarnation after it remains continuously
    /// `Unreachable` for the specified duration (convenient for dev/AP clusters).
    UnreachableTimeout(Duration),
}

/// Bounded monotonic quarantine table ensuring no quarantined `(node, epoch)`
/// can ever be resurrected, while allowing a freshly restarted node with a
/// strictly newer `epoch` to rejoin cleanly.
#[derive(Clone, Debug)]
pub struct QuarantineTable<N = u32> {
    max_entries: usize,
    by_node: BTreeMap<N, u64>,
    order: VecDeque<N>,
}

impl<N> Default for QuarantineTable<N> {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_QUARANTINE_ENTRIES)
    }
}

impl<N> QuarantineTable<N> {
    /// Creates a bounded quarantine table retaining at most `max_entries` distinct node records.
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            by_node: BTreeMap::new(),
            order: VecDeque::new(),
        }
    }

    /// Returns the number of tracked quarantined nodes.
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_node.len()
    }

    /// Returns `true` if no nodes are quarantined.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_node.is_empty()
    }
}

impl<N: Copy + Ord> QuarantineTable<N> {
    /// Permanently fences `(node, epoch)` and all older epochs (`<= epoch`) for `node`.
    ///
    /// Returns `true` if the quarantine watermark advanced.
    pub fn quarantine(&mut self, node: N, epoch: u64) -> bool {
        if let Some(current) = self.by_node.get_mut(&node) {
            if epoch > *current {
                *current = epoch;
                return true;
            }
            return false;
        }
        while self.by_node.len() >= self.max_entries {
            if let Some(oldest) = self.order.pop_front() {
                self.by_node.remove(&oldest);
            } else {
                break;
            }
        }
        self.by_node.insert(node, epoch);
        self.order.push_back(node);
        true
    }

    /// Returns `true` if `(node, epoch)` has been quarantined (i.e. `epoch <= watermark`).
    #[inline]
    #[must_use]
    pub fn is_quarantined(&self, node: N, epoch: u64) -> bool {
        self.by_node
            .get(&node)
            .is_some_and(|&watermark| epoch <= watermark)
    }

    /// Returns the highest quarantined epoch recorded for `node`, if any.
    #[inline]
    #[must_use]
    pub fn quarantined_epoch(&self, node: N) -> Option<u64> {
        self.by_node.get(&node).copied()
    }

    /// Returns all currently quarantined `(node, epoch)` watermark entries ordered by `node`.
    #[must_use]
    pub fn entries(&self) -> Vec<(N, u64)> {
        self.by_node.iter().map(|(&n, &e)| (n, e)).collect()
    }
}

/// High-level cluster membership events emitted by [`SwimMembership`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClusterEvent<N = u32, M = ()> {
    /// A previously unknown cluster peer was discovered via seed or gossip.
    MemberJoined(MemberRecord<N, M>),
    /// An existing peer's address, metadata, or epoch changed.
    MemberUpdated(MemberRecord<N, M>),
    /// A peer became reachable (or recovered from advisory `Unreachable`/`Suspect`).
    MemberReachable {
        /// Peer node identifier.
        node_id: N,
        /// Peer boot epoch.
        node_epoch: u64,
    },
    /// A peer crossed the Phi-accrual suspicion threshold or SWIM timeout (reversible).
    MemberUnreachable {
        /// Peer node identifier.
        node_id: N,
        /// Peer boot epoch.
        node_epoch: u64,
    },
    /// A peer incarnation was permanently quarantined / declared down.
    MemberQuarantined {
        /// Quarantined peer node identifier.
        node_id: N,
        /// Quarantined peer boot epoch.
        node_epoch: u64,
    },
}

/// Configuration for the [`SwimMembership`] protocol state machine.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SwimConfig {
    /// Period between SWIM protocol probe rounds (default `200ms`).
    pub probe_interval: Duration,
    /// Time to wait for a direct `Ack` before issuing indirect `PingReq` probes.
    pub direct_probe_timeout: Duration,
    /// Number of random proxy peers asked to perform indirect probing (`k`, default `2`).
    pub indirect_probe_count: usize,
    /// Maximum number of member records piggybacked per gossip frame (default `16`).
    pub max_digest_members: usize,
    /// Phi-accrual failure detector configuration.
    pub phi: PhiAccrualConfig,
    /// Policy governing transition from advisory `Unreachable` to permanent `Quarantined`.
    pub downing_policy: DowningPolicy,
}

impl Default for SwimConfig {
    fn default() -> Self {
        Self {
            probe_interval: Duration::from_millis(200),
            direct_probe_timeout: Duration::from_millis(120),
            indirect_probe_count: 2,
            max_digest_members: 16,
            phi: PhiAccrualConfig::default(),
            downing_policy: DowningPolicy::Manual,
        }
    }
}

/// Side-effect actions produced by [`SwimMembership`] for the transport driver to execute.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SwimAction<N = u32, M = ()> {
    /// Send a direct `Ping` to `target` carrying `digest`.
    SendPing {
        /// Target peer node identifier.
        target: N,
        /// Target peer socket address.
        addr: SocketAddr,
        /// Probe sequence number.
        seq: u64,
        /// Bounded piggybacked gossip digest.
        digest: Vec<MemberRecord<N, M>>,
    },
    /// Ask `proxy` to indirectly probe `target` on our behalf.
    SendPingReq {
        /// Proxy peer node identifier.
        proxy: N,
        /// Proxy peer socket address.
        proxy_addr: SocketAddr,
        /// Probe sequence number.
        seq: u64,
        /// Suspected target node identifier.
        target: N,
        /// Suspected target socket address.
        target_addr: SocketAddr,
    },
    /// Upsert peer address in the transport's peer directory.
    UpsertPeer {
        /// Peer node identifier.
        node_id: N,
        /// Peer socket address.
        addr: SocketAddr,
    },
    /// Tear down outbound links and fire watches for a quarantined incarnation.
    QuarantinePeer {
        /// Quarantined peer node identifier.
        node_id: N,
        /// Quarantined peer boot epoch.
        node_epoch: u64,
    },
    /// Broadcast a [`ClusterEvent`] to local subscribers and topology providers.
    EmitEvent(ClusterEvent<N, M>),
}

/// Actions and piggybacked reply digest produced by [`SwimMembership::on_gossip_ping`].
pub type PingOutcome<N = u32, M = ()> = (Vec<SwimAction<N, M>>, Vec<MemberRecord<N, M>>);

/// Deterministic PRNG seed helper for node identifier types.
pub trait NodeKey: Copy + Ord {
    /// Returns a 64-bit mixing value used to seed deterministic PRNG selection.
    fn seed_u64(self) -> u64;
}

impl NodeKey for u32 {
    #[inline]
    fn seed_u64(self) -> u64 {
        u64::from(self)
    }
}

impl NodeKey for u64 {
    #[inline]
    fn seed_u64(self) -> u64 {
        self
    }
}

impl NodeKey for usize {
    #[inline]
    fn seed_u64(self) -> u64 {
        self as u64
    }
}

#[derive(Clone)]
struct PeerEntry<N, M> {
    record: MemberRecord<N, M>,
    detector: PhiAccrualDetector,
    unreachable_since: Option<Instant>,
}

#[derive(Clone)]
struct PendingProbe<N> {
    target: N,
    target_epoch: u64,
    target_addr: SocketAddr,
    seq: u64,
    started_at: Instant,
    indirect_sent: bool,
}

/// Pure `#![no_std]` deterministic SWIM gossip + Phi-accrual membership state machine.
#[derive(Clone)]
pub struct SwimMembership<N = u32, M = ()> {
    local: MemberRecord<N, M>,
    config: SwimConfig,
    peers: BTreeMap<N, PeerEntry<N, M>>,
    quarantine: QuarantineTable<N>,
    pending_probe: Option<PendingProbe<N>>,
    last_probe_started: Option<Instant>,
    next_seq: u64,
    rng_state: u64,
    probe_cursor: usize,
}

impl<N: fmt::Debug, M: fmt::Debug> fmt::Debug for SwimMembership<N, M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SwimMembership")
            .field("local", &self.local)
            .field("peer_count", &self.peers.len())
            .field("quarantined_count", &self.quarantine.len())
            .finish()
    }
}

impl<N: NodeKey, M: Clone + PartialEq + Eq> SwimMembership<N, M> {
    /// Creates a new [`SwimMembership`] state machine for the local node,
    /// seeding its deterministic xorshift PRNG from `(node_id, node_epoch)`.
    #[must_use]
    pub fn new(
        node_id: N,
        node_epoch: u64,
        listen_addr: SocketAddr,
        meta: M,
        config: SwimConfig,
    ) -> Self {
        let seed = ((node_id.seed_u64() << 32) ^ node_epoch ^ 0x9e37_79b9_7f4a_7c15).max(1);
        Self::with_seed(node_id, node_epoch, listen_addr, meta, config, seed)
    }
}

impl<N: Copy + Ord, M: Clone + PartialEq + Eq> SwimMembership<N, M> {
    /// Creates a new [`SwimMembership`] state machine with an explicit PRNG `rng_seed`.
    #[must_use]
    pub fn with_seed(
        node_id: N,
        node_epoch: u64,
        listen_addr: SocketAddr,
        meta: M,
        config: SwimConfig,
        rng_seed: u64,
    ) -> Self {
        let mut cfg = config;
        cfg.max_digest_members = cfg.max_digest_members.clamp(1, MAX_GOSSIP_DIGEST_MEMBERS);
        if cfg.probe_interval.is_zero() {
            cfg.probe_interval = Duration::from_millis(200);
        }
        let max_direct = (cfg.probe_interval / 2).max(Duration::from_millis(1));
        if cfg.direct_probe_timeout.is_zero() || cfg.direct_probe_timeout > max_direct {
            cfg.direct_probe_timeout = max_direct;
        }
        Self {
            local: MemberRecord {
                node_id,
                node_epoch,
                addr: listen_addr,
                meta,
                status: MemberStatus::Alive,
                incarnation: 1,
            },
            config: cfg,
            peers: BTreeMap::new(),
            quarantine: QuarantineTable::default(),
            pending_probe: None,
            last_probe_started: None,
            next_seq: 1,
            rng_state: rng_seed.max(1),
            probe_cursor: 0,
        }
    }

    /// Updates the local node's advertised listening [`SocketAddr`].
    #[inline]
    pub fn set_local_addr(&mut self, addr: SocketAddr) {
        self.local.addr = addr;
    }

    /// Returns a reference to this node's current [`MemberRecord`].
    #[inline]
    #[must_use]
    pub const fn local_record(&self) -> &MemberRecord<N, M> {
        &self.local
    }

    /// Returns the SWIM configuration.
    #[inline]
    #[must_use]
    pub const fn config(&self) -> SwimConfig {
        self.config
    }

    /// Returns a snapshot of all known remote [`MemberRecord`]s.
    #[must_use]
    pub fn members(&self) -> Vec<MemberRecord<N, M>> {
        self.peers.values().map(|e| e.record.clone()).collect()
    }

    /// Returns a specific remote peer's [`MemberRecord`], if known.
    #[must_use]
    pub fn member(&self, node_id: N) -> Option<MemberRecord<N, M>> {
        self.peers.get(&node_id).map(|e| e.record.clone())
    }

    /// Returns all currently reachable (`Alive` or `Suspect`) remote peers.
    #[must_use]
    pub fn reachable_peers(&self) -> Vec<MemberRecord<N, M>> {
        self.peers
            .values()
            .filter(|e| matches!(e.record.status, MemberStatus::Alive | MemberStatus::Suspect))
            .map(|e| e.record.clone())
            .collect()
    }

    /// Returns `true` if `(node_id, node_epoch)` has been permanently quarantined.
    #[inline]
    #[must_use]
    pub fn is_quarantined(&self, node_id: N, node_epoch: u64) -> bool {
        self.quarantine.is_quarantined(node_id, node_epoch)
    }

    /// Returns the highest quarantined epoch recorded for `node_id`, if any.
    #[inline]
    #[must_use]
    pub fn quarantined_epoch(&self, node_id: N) -> Option<u64> {
        self.quarantine.quarantined_epoch(node_id)
    }

    /// Returns all currently quarantined `(node_id, node_epoch)` entries ordered by `node_id`.
    #[must_use]
    pub fn quarantined_nodes(&self) -> Vec<(N, u64)> {
        self.quarantine.entries()
    }

    /// Returns the current Phi-accrual suspicion score for `node_id` at `now`.
    #[must_use]
    pub fn phi(&self, node_id: N, now: Instant) -> Option<f64> {
        self.peers.get(&node_id).map(|e| e.detector.phi(now))
    }

    /// Registers or refreshes a peer directly learned from a seed handshake or config.
    pub fn observe_peer(
        &mut self,
        node_id: N,
        node_epoch: u64,
        addr: SocketAddr,
        meta: M,
        now: Instant,
    ) -> Vec<SwimAction<N, M>> {
        let rec = MemberRecord {
            node_id,
            node_epoch,
            addr,
            meta,
            status: MemberStatus::Alive,
            incarnation: 1,
        };
        let mut actions = Vec::new();
        self.merge_member(rec, now, true, &mut actions);
        actions
    }

    /// Authoritatively quarantines `(node_id, node_epoch)` (invoked by operator,
    /// consensus authority, or [`DowningPolicy::UnreachableTimeout`]).
    pub fn quarantine_node(&mut self, node_id: N, node_epoch: u64) -> Vec<SwimAction<N, M>> {
        let mut actions = Vec::new();
        if node_id == self.local.node_id {
            return actions;
        }
        let advanced = self.quarantine.quarantine(node_id, node_epoch);
        if let Some(entry) = self.peers.get_mut(&node_id) {
            if entry.record.node_epoch <= node_epoch {
                let was_quarantined = entry.record.status == MemberStatus::Quarantined
                    && entry.record.node_epoch == node_epoch;
                entry.record.node_epoch = node_epoch;
                entry.record.status = MemberStatus::Quarantined;
                entry.record.incarnation = entry.record.incarnation.saturating_add(1);
                entry.unreachable_since = None;
                if !was_quarantined || advanced {
                    actions.push(SwimAction::QuarantinePeer {
                        node_id,
                        node_epoch,
                    });
                    actions.push(SwimAction::EmitEvent(ClusterEvent::MemberQuarantined {
                        node_id,
                        node_epoch,
                    }));
                }
            }
        } else if advanced {
            actions.push(SwimAction::QuarantinePeer {
                node_id,
                node_epoch,
            });
            actions.push(SwimAction::EmitEvent(ClusterEvent::MemberQuarantined {
                node_id,
                node_epoch,
            }));
        }
        if self
            .pending_probe
            .as_ref()
            .is_some_and(|p| p.target == node_id && p.target_epoch <= node_epoch)
        {
            self.pending_probe = None;
        }
        actions
    }

    /// Processes an inbound `GossipPing`, merging sender and digest state and returning
    /// `(actions, reply_digest)` to echo in `GossipAck`.
    pub fn on_gossip_ping(
        &mut self,
        sender: MemberRecord<N, M>,
        digest: &[MemberRecord<N, M>],
        now: Instant,
    ) -> PingOutcome<N, M> {
        if self
            .quarantine
            .is_quarantined(sender.node_id, sender.node_epoch)
        {
            return (Vec::new(), Vec::new());
        }
        let mut actions = Vec::new();
        self.merge_member(sender, now, true, &mut actions);
        for rec in digest.iter().take(MAX_GOSSIP_DIGEST_MEMBERS) {
            self.merge_member(rec.clone(), now, false, &mut actions);
        }
        let reply_digest = self.build_digest();
        (actions, reply_digest)
    }

    /// Processes an inbound `GossipAck` in response to a direct probe.
    pub fn on_gossip_ack(
        &mut self,
        seq: u64,
        sender: MemberRecord<N, M>,
        digest: &[MemberRecord<N, M>],
        now: Instant,
    ) -> Vec<SwimAction<N, M>> {
        if self
            .quarantine
            .is_quarantined(sender.node_id, sender.node_epoch)
        {
            return Vec::new();
        }
        let mut actions = Vec::new();
        if self
            .pending_probe
            .as_ref()
            .is_some_and(|p| p.seq == seq && p.target == sender.node_id)
        {
            self.pending_probe = None;
        }
        self.merge_member(sender, now, true, &mut actions);
        for rec in digest.iter().take(MAX_GOSSIP_DIGEST_MEMBERS) {
            self.merge_member(rec.clone(), now, false, &mut actions);
        }
        actions
    }

    /// Processes an inbound `GossipPingReqAck` returned by an indirect proxy peer.
    pub fn on_indirect_ack(
        &mut self,
        seq: u64,
        target_node: N,
        target_epoch: u64,
        ok: bool,
        now: Instant,
    ) -> Vec<SwimAction<N, M>> {
        let mut actions = Vec::new();
        if !ok {
            return actions;
        }
        if self.quarantine.is_quarantined(target_node, target_epoch) {
            return actions;
        }
        if self
            .pending_probe
            .as_ref()
            .is_some_and(|p| p.seq == seq && p.target == target_node)
        {
            self.pending_probe = None;
        }
        if let Some(entry) = self.peers.get_mut(&target_node)
            && entry.record.node_epoch == target_epoch
            && entry.record.status != MemberStatus::Quarantined
        {
            let prev = entry.record.status;
            entry.detector.heartbeat(now);
            entry.record.status = MemberStatus::Alive;
            entry.unreachable_since = None;
            if prev == MemberStatus::Unreachable {
                actions.push(SwimAction::EmitEvent(ClusterEvent::MemberReachable {
                    node_id: target_node,
                    node_epoch: target_epoch,
                }));
            }
        }
        actions
    }

    /// Advances periodic SWIM probing, indirect probe escalation, Phi-accrual evaluation,
    /// and optional [`DowningPolicy::UnreachableTimeout`] quarantine checks at `now`.
    pub fn tick(&mut self, now: Instant) -> Vec<SwimAction<N, M>> {
        let mut actions = Vec::new();

        if let Some(ref mut probe) = self.pending_probe {
            let elapsed = now.saturating_duration_since(probe.started_at);
            if !probe.indirect_sent && elapsed >= self.config.direct_probe_timeout {
                probe.indirect_sent = true;
                let target = probe.target;
                let target_addr = probe.target_addr;
                let seq = probe.seq;
                if let Some(entry) = self.peers.get_mut(&target)
                    && entry.record.status == MemberStatus::Alive
                {
                    entry.record.status = MemberStatus::Suspect;
                }
                let proxies = self.pick_proxies(target, self.config.indirect_probe_count);
                for (proxy, proxy_addr) in proxies {
                    actions.push(SwimAction::SendPingReq {
                        proxy,
                        proxy_addr,
                        seq,
                        target,
                        target_addr,
                    });
                }
            } else if elapsed >= self.config.probe_interval {
                let target = probe.target;
                self.pending_probe = None;
                if let Some(entry) = self.peers.get_mut(&target)
                    && entry.record.status != MemberStatus::Quarantined
                    && entry.record.status != MemberStatus::Unreachable
                {
                    entry.record.status = MemberStatus::Unreachable;
                    entry.unreachable_since = Some(now);
                    actions.push(SwimAction::EmitEvent(ClusterEvent::MemberUnreachable {
                        node_id: entry.record.node_id,
                        node_epoch: entry.record.node_epoch,
                    }));
                }
            }
        }

        let mut to_quarantine: Vec<(N, u64)> = Vec::new();
        for entry in self.peers.values_mut() {
            if entry.record.status == MemberStatus::Quarantined {
                continue;
            }
            if !entry.detector.is_available(now)
                && entry.record.status != MemberStatus::Unreachable
            {
                entry.record.status = MemberStatus::Unreachable;
                entry.unreachable_since = Some(now);
                actions.push(SwimAction::EmitEvent(ClusterEvent::MemberUnreachable {
                    node_id: entry.record.node_id,
                    node_epoch: entry.record.node_epoch,
                }));
            }
            if entry.record.status == MemberStatus::Unreachable
                && let DowningPolicy::UnreachableTimeout(limit) = self.config.downing_policy
                && let Some(since) = entry.unreachable_since
                && now.saturating_duration_since(since) >= limit
            {
                to_quarantine.push((entry.record.node_id, entry.record.node_epoch));
            }
        }

        for (nid, epoch) in to_quarantine {
            actions.extend(self.quarantine_node(nid, epoch));
        }

        let probe_due = self
            .last_probe_started
            .is_none_or(|prev| now.saturating_duration_since(prev) >= self.config.probe_interval);
        if self.pending_probe.is_none()
            && probe_due
            && let Some((target, target_epoch, addr)) = self.pick_next_probe_target()
        {
            let seq = self.next_seq;
            self.next_seq = self.next_seq.wrapping_add(1).max(1);
            self.last_probe_started = Some(now);
            self.pending_probe = Some(PendingProbe {
                target,
                target_epoch,
                target_addr: addr,
                seq,
                started_at: now,
                indirect_sent: false,
            });
            let digest = self.build_digest();
            actions.push(SwimAction::SendPing {
                target,
                addr,
                seq,
                digest,
            });
        }

        actions
    }

    /// Builds a bounded digest of local + remote member records for piggybacking.
    pub fn build_digest(&mut self) -> Vec<MemberRecord<N, M>> {
        let mut out =
            Vec::with_capacity(self.config.max_digest_members.min(self.peers.len() + 1));
        out.push(self.local.clone());
        let keys: Vec<N> = self.peers.keys().copied().collect();
        if keys.is_empty() {
            return out;
        }
        let budget = self.config.max_digest_members.saturating_sub(1);
        if keys.len() <= budget {
            for k in keys {
                if let Some(e) = self.peers.get(&k) {
                    out.push(e.record.clone());
                }
            }
            return out;
        }
        let start = (self.next_rand() as usize) % keys.len();
        for i in 0..budget {
            let k = keys[(start + i) % keys.len()];
            if let Some(e) = self.peers.get(&k) {
                out.push(e.record.clone());
            }
        }
        out
    }

    fn merge_member(
        &mut self,
        incoming: MemberRecord<N, M>,
        now: Instant,
        direct_heartbeat: bool,
        actions: &mut Vec<SwimAction<N, M>>,
    ) {
        if incoming.node_id == self.local.node_id {
            if incoming.node_epoch == self.local.node_epoch
                && matches!(
                    incoming.status,
                    MemberStatus::Suspect | MemberStatus::Unreachable
                )
                && incoming.incarnation >= self.local.incarnation
            {
                self.local.incarnation = incoming.incarnation.saturating_add(1);
            }
            return;
        }

        if incoming.status == MemberStatus::Quarantined {
            actions.extend(self.quarantine_node(incoming.node_id, incoming.node_epoch));
            return;
        }

        if self
            .quarantine
            .is_quarantined(incoming.node_id, incoming.node_epoch)
        {
            return;
        }

        let Some(existing) = self.peers.get_mut(&incoming.node_id) else {
            let mut detector = PhiAccrualDetector::new(self.config.phi);
            if direct_heartbeat || incoming.status == MemberStatus::Alive {
                detector.heartbeat(now);
            }
            let record = MemberRecord {
                status: if direct_heartbeat {
                    MemberStatus::Alive
                } else {
                    incoming.status
                },
                ..incoming
            };
            let unreachable_since = if record.status == MemberStatus::Unreachable {
                Some(now)
            } else {
                None
            };
            let node_id = record.node_id;
            let node_epoch = record.node_epoch;
            let addr = record.addr;
            let status = record.status;
            self.peers.insert(
                node_id,
                PeerEntry {
                    record: record.clone(),
                    detector,
                    unreachable_since,
                },
            );
            actions.push(SwimAction::UpsertPeer { node_id, addr });
            actions.push(SwimAction::EmitEvent(ClusterEvent::MemberJoined(record)));
            if status == MemberStatus::Alive {
                actions.push(SwimAction::EmitEvent(ClusterEvent::MemberReachable {
                    node_id,
                    node_epoch,
                }));
            }
            return;
        };

        if incoming.node_epoch < existing.record.node_epoch {
            return;
        }

        if incoming.node_epoch > existing.record.node_epoch {
            let old_epoch = existing.record.node_epoch;
            let _ = self.quarantine.quarantine(incoming.node_id, old_epoch);
            let mut detector = PhiAccrualDetector::new(self.config.phi);
            detector.heartbeat(now);
            let record = MemberRecord {
                status: if direct_heartbeat {
                    MemberStatus::Alive
                } else {
                    incoming.status
                },
                ..incoming
            };
            existing.record = record.clone();
            existing.detector = detector;
            existing.unreachable_since = if record.status == MemberStatus::Unreachable {
                Some(now)
            } else {
                None
            };
            actions.push(SwimAction::QuarantinePeer {
                node_id: record.node_id,
                node_epoch: old_epoch,
            });
            actions.push(SwimAction::UpsertPeer {
                node_id: record.node_id,
                addr: record.addr,
            });
            let node_id = record.node_id;
            let node_epoch = record.node_epoch;
            let status = record.status;
            actions.push(SwimAction::EmitEvent(ClusterEvent::MemberUpdated(record)));
            if status == MemberStatus::Alive {
                actions.push(SwimAction::EmitEvent(ClusterEvent::MemberReachable {
                    node_id,
                    node_epoch,
                }));
            }
            return;
        }

        if existing.record.status == MemberStatus::Quarantined {
            return;
        }

        let prev_status = existing.record.status;
        let prev_addr = existing.record.addr;
        let prev_meta = existing.record.meta.clone();

        if direct_heartbeat {
            existing.detector.heartbeat(now);
            existing.record.status = MemberStatus::Alive;
            existing.record.incarnation = existing.record.incarnation.max(incoming.incarnation);
            existing.record.addr = incoming.addr;
            existing.record.meta = incoming.meta;
            existing.unreachable_since = None;
        } else if incoming.incarnation > existing.record.incarnation {
            existing.record.incarnation = incoming.incarnation;
            existing.record.status = incoming.status;
            existing.record.addr = incoming.addr;
            existing.record.meta = incoming.meta;
            if incoming.status == MemberStatus::Alive {
                existing.detector.heartbeat(now);
                existing.unreachable_since = None;
            } else if incoming.status == MemberStatus::Unreachable
                && existing.unreachable_since.is_none()
            {
                existing.unreachable_since = Some(now);
            }
        } else if incoming.incarnation == existing.record.incarnation
            && incoming.status.severity_rank() > existing.record.status.severity_rank()
        {
            existing.record.status = incoming.status;
            if incoming.status == MemberStatus::Unreachable && existing.unreachable_since.is_none()
            {
                existing.unreachable_since = Some(now);
            }
        }

        let updated_rec = existing.record.clone();
        if updated_rec.addr != prev_addr {
            actions.push(SwimAction::UpsertPeer {
                node_id: updated_rec.node_id,
                addr: updated_rec.addr,
            });
        }
        let updated_status = updated_rec.status;
        let updated_node_id = updated_rec.node_id;
        let updated_node_epoch = updated_rec.node_epoch;
        if updated_rec.addr != prev_addr || updated_rec.meta != prev_meta {
            actions.push(SwimAction::EmitEvent(ClusterEvent::MemberUpdated(
                updated_rec,
            )));
        }
        if prev_status == MemberStatus::Unreachable && updated_status == MemberStatus::Alive {
            actions.push(SwimAction::EmitEvent(ClusterEvent::MemberReachable {
                node_id: updated_node_id,
                node_epoch: updated_node_epoch,
            }));
        } else if prev_status != MemberStatus::Unreachable
            && updated_status == MemberStatus::Unreachable
        {
            actions.push(SwimAction::EmitEvent(ClusterEvent::MemberUnreachable {
                node_id: updated_node_id,
                node_epoch: updated_node_epoch,
            }));
        }
    }

    fn pick_next_probe_target(&mut self) -> Option<(N, u64, SocketAddr)> {
        let candidates: Vec<(N, u64, SocketAddr)> = self
            .peers
            .values()
            .filter(|e| e.record.status != MemberStatus::Quarantined)
            .map(|e| (e.record.node_id, e.record.node_epoch, e.record.addr))
            .collect();
        if candidates.is_empty() {
            return None;
        }
        let idx = self.probe_cursor % candidates.len();
        self.probe_cursor = self.probe_cursor.wrapping_add(1);
        Some(candidates[idx])
    }

    fn pick_proxies(&mut self, exclude: N, count: usize) -> Vec<(N, SocketAddr)> {
        if count == 0 {
            return Vec::new();
        }
        let mut eligible: Vec<(N, SocketAddr)> = self
            .peers
            .values()
            .filter(|e| e.record.node_id != exclude && e.record.status == MemberStatus::Alive)
            .map(|e| (e.record.node_id, e.record.addr))
            .collect();
        if eligible.len() <= count {
            return eligible;
        }
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let idx = (self.next_rand() as usize) % eligible.len();
            out.push(eligible.swap_remove(idx));
        }
        out
    }

    fn next_rand(&mut self) -> u64 {
        let mut x = self.rng_state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng_state = x.max(1);
        x
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::net::{IpAddr, Ipv4Addr};
    use stateright::{Checker, Model, Property};

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
    }

    #[test]
    fn phi_accrual_detects_missed_heartbeats_and_recovers() {
        let mut det = PhiAccrualDetector::new(PhiAccrualConfig {
            threshold: 6.0,
            min_std_deviation: Duration::from_millis(20),
            acceptable_heartbeat_pause: Duration::from_millis(50),
            first_heartbeat_estimate: Duration::from_millis(100),
            ..PhiAccrualConfig::default()
        });
        assert_eq!(det.phi(Instant::from_millis(0)), 0.0);
        for step in 0..10 {
            det.heartbeat(Instant::from_millis(step * 100));
        }
        assert!(det.is_available(Instant::from_millis(980)));
        assert!(!det.is_available(Instant::from_millis(3000)));
        det.heartbeat(Instant::from_millis(3010));
        assert!(det.is_available(Instant::from_millis(3050)));
    }

    #[test]
    fn quarantine_table_is_monotonic_and_allows_higher_epoch() {
        let mut qt: QuarantineTable<u32> = QuarantineTable::new(2);
        assert!(qt.quarantine(1, 5));
        assert!(!qt.quarantine(1, 3));
        assert!(qt.is_quarantined(1, 1));
        assert!(qt.is_quarantined(1, 5));
        assert!(!qt.is_quarantined(1, 6));
        assert!(qt.quarantine(2, 1));
        assert!(qt.quarantine(3, 1));
        assert_eq!(qt.len(), 2);
    }

    #[test]
    fn swim_discovers_refutes_suspect_and_quarantines_monotonically() {
        let cfg = SwimConfig::default();
        let mut n1: SwimMembership<u32, u16> = SwimMembership::new(1, 1, addr(7001), 4, cfg);
        let mut n2: SwimMembership<u32, u16> = SwimMembership::new(2, 1, addr(7002), 8, cfg);
        let mut n3: SwimMembership<u32, u16> = SwimMembership::new(3, 1, addr(7003), 2, cfg);

        let t0 = Instant::from_millis(0);
        n1.observe_peer(2, 1, addr(7002), 8, t0);
        n2.observe_peer(3, 1, addr(7003), 2, t0);

        let actions = n1.tick(Instant::from_millis(250));
        let Some(SwimAction::SendPing { seq, digest, .. }) = actions.into_iter().next() else {
            panic!("expected direct ping from n1 to n2");
        };
        let (_n2_acts, reply_digest) = n2.on_gossip_ping(*n1.local_record(), &digest, Instant::from_millis(260));
        let ack_acts = n1.on_gossip_ack(seq, *n2.local_record(), &reply_digest, Instant::from_millis(270));
        assert!(
            ack_acts
                .iter()
                .any(|a| matches!(a, SwimAction::EmitEvent(ClusterEvent::MemberJoined(r)) if r.node_id == 3 && r.meta == 2))
        );

        let suspect_self = MemberRecord {
            status: MemberStatus::Suspect,
            ..*n3.local_record()
        };
        let _ = n3.on_gossip_ping(*n2.local_record(), &[suspect_self], Instant::from_millis(300));
        assert_eq!(n3.local_record().incarnation, 2);

        let q_acts = n1.quarantine_node(3, 1);
        assert!(
            q_acts
                .iter()
                .any(|a| matches!(a, SwimAction::QuarantinePeer { node_id: 3, node_epoch: 1 }))
        );
        assert!(n1.is_quarantined(3, 1));

        let stale_alive = MemberRecord {
            node_id: 3,
            node_epoch: 1,
            addr: addr(7003),
            meta: 2,
            status: MemberStatus::Alive,
            incarnation: 99,
        };
        let (stale_acts, _) = n1.on_gossip_ping(stale_alive, &[], Instant::from_millis(400));
        assert!(stale_acts.is_empty());
        assert_eq!(n1.member(3).unwrap().status, MemberStatus::Quarantined);

        let restarted_acts = n1.observe_peer(3, 2, addr(7003), 2, Instant::from_millis(500));
        assert!(
            restarted_acts
                .iter()
                .any(|a| matches!(a, SwimAction::EmitEvent(ClusterEvent::MemberReachable { node_id: 3, node_epoch: 2 })))
        );
        assert_eq!(n1.member(3).unwrap().status, MemberStatus::Alive);
    }

    #[derive(Clone, Debug, PartialEq, Eq, Hash)]
    struct SwimModelState {
        n1_n2_status: MemberStatus,
        n1_n2_epoch: u64,
        n1_n2_quarantined: bool,
        n2_incarnation: u64,
        quarantined_epoch1: bool,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum SwimModelAction {
        SuspectN2OnN1,
        GossipSuspectToN2,
        GossipRefutationBackToN1,
        QuarantineN2Epoch1,
        ReplayStaleAliveEpoch1,
        RestartN2Epoch2,
    }

    struct SwimStaterightModel;

    impl Model for SwimStaterightModel {
        type State = SwimModelState;
        type Action = SwimModelAction;

        fn init_states(&self) -> Vec<Self::State> {
            alloc::vec![SwimModelState {
                n1_n2_status: MemberStatus::Alive,
                n1_n2_epoch: 1,
                n1_n2_quarantined: false,
                n2_incarnation: 1,
                quarantined_epoch1: false,
            }]
        }

        fn actions(&self, s: &Self::State, out: &mut Vec<Self::Action>) {
            if s.n1_n2_status == MemberStatus::Alive && !s.quarantined_epoch1 {
                out.push(SwimModelAction::SuspectN2OnN1);
            }
            if s.n1_n2_status == MemberStatus::Suspect && s.n2_incarnation == 1 {
                out.push(SwimModelAction::GossipSuspectToN2);
            }
            if s.n2_incarnation > 1 && s.n1_n2_status == MemberStatus::Suspect {
                out.push(SwimModelAction::GossipRefutationBackToN1);
            }
            if !s.quarantined_epoch1 {
                out.push(SwimModelAction::QuarantineN2Epoch1);
            }
            if s.quarantined_epoch1 {
                out.push(SwimModelAction::ReplayStaleAliveEpoch1);
                if s.n1_n2_epoch == 1 {
                    out.push(SwimModelAction::RestartN2Epoch2);
                }
            }
        }

        fn next_state(&self, last: &Self::State, act: Self::Action) -> Option<Self::State> {
            let mut n1: SwimMembership<u32, ()> =
                SwimMembership::new(1, 1, addr(8001), (), SwimConfig::default());
            let mut n2: SwimMembership<u32, ()> =
                SwimMembership::new(2, last.n1_n2_epoch, addr(8002), (), SwimConfig::default());
            n1.observe_peer(2, last.n1_n2_epoch, addr(8002), (), Instant::from_millis(0));
            if last.quarantined_epoch1 {
                n1.quarantine_node(2, 1);
                if last.n1_n2_epoch == 2 {
                    n1.observe_peer(2, 2, addr(8002), (), Instant::from_millis(10));
                }
            }
            if last.n1_n2_status == MemberStatus::Suspect {
                let sus = MemberRecord {
                    node_id: 2,
                    node_epoch: 1,
                    addr: addr(8002),
                    meta: (),
                    status: MemberStatus::Suspect,
                    incarnation: 1,
                };
                let _ = n1.on_gossip_ping(
                    MemberRecord {
                        node_id: 3,
                        node_epoch: 1,
                        addr: addr(8003),
                        meta: (),
                        status: MemberStatus::Alive,
                        incarnation: 1,
                    },
                    &[sus],
                    Instant::from_millis(5),
                );
            }
            if last.n2_incarnation > 1 {
                let sus = MemberRecord {
                    node_id: 2,
                    node_epoch: 1,
                    addr: addr(8002),
                    meta: (),
                    status: MemberStatus::Suspect,
                    incarnation: 1,
                };
                let _ = n2.on_gossip_ping(*n1.local_record(), &[sus], Instant::from_millis(6));
            }

            let mut next = last.clone();
            match act {
                SwimModelAction::SuspectN2OnN1 => {
                    let sus = MemberRecord {
                        node_id: 2,
                        node_epoch: 1,
                        addr: addr(8002),
                        meta: (),
                        status: MemberStatus::Suspect,
                        incarnation: 1,
                    };
                    let _ = n1.on_gossip_ping(
                        MemberRecord {
                            node_id: 3,
                            node_epoch: 1,
                            addr: addr(8003),
                            meta: (),
                            status: MemberStatus::Alive,
                            incarnation: 1,
                        },
                        &[sus],
                        Instant::from_millis(20),
                    );
                }
                SwimModelAction::GossipSuspectToN2 => {
                    let sus = MemberRecord {
                        node_id: 2,
                        node_epoch: 1,
                        addr: addr(8002),
                        meta: (),
                        status: MemberStatus::Suspect,
                        incarnation: 1,
                    };
                    let _ = n2.on_gossip_ping(*n1.local_record(), &[sus], Instant::from_millis(30));
                    next.n2_incarnation = n2.local_record().incarnation;
                }
                SwimModelAction::GossipRefutationBackToN1 => {
                    let _ = n1.on_gossip_ack(1, *n2.local_record(), &[], Instant::from_millis(40));
                }
                SwimModelAction::QuarantineN2Epoch1 => {
                    let _ = n1.quarantine_node(2, 1);
                    next.quarantined_epoch1 = true;
                }
                SwimModelAction::ReplayStaleAliveEpoch1 => {
                    let stale = MemberRecord {
                        node_id: 2,
                        node_epoch: 1,
                        addr: addr(8002),
                        meta: (),
                        status: MemberStatus::Alive,
                        incarnation: 999,
                    };
                    let _ = n1.on_gossip_ping(stale, &[], Instant::from_millis(50));
                }
                SwimModelAction::RestartN2Epoch2 => {
                    let _ = n1.observe_peer(2, 2, addr(8002), (), Instant::from_millis(60));
                }
            }

            let m = n1.member(2).expect("peer 2 tracked");
            next.n1_n2_status = m.status;
            next.n1_n2_epoch = m.node_epoch;
            next.n1_n2_quarantined = n1.is_quarantined(2, 1);
            Some(next)
        }

        fn properties(&self) -> Vec<Property<Self>> {
            alloc::vec![
                Property::<Self>::always("quarantined epoch 1 never resurrects", |_, s| {
                    !s.quarantined_epoch1
                        || (s.n1_n2_quarantined
                            && (s.n1_n2_epoch > 1 || s.n1_n2_status == MemberStatus::Quarantined))
                }),
                Property::<Self>::sometimes("suspect refutation restores Alive", |_, s| {
                    !s.quarantined_epoch1
                        && s.n2_incarnation == 2
                        && s.n1_n2_status == MemberStatus::Alive
                }),
                Property::<Self>::sometimes("restarted epoch 2 rejoins cleanly", |_, s| {
                    s.quarantined_epoch1
                        && s.n1_n2_epoch == 2
                        && s.n1_n2_status == MemberStatus::Alive
                }),
            ]
        }
    }

    #[test]
    fn indirect_probe_recovers_before_unreachable() {
        let cfg = SwimConfig {
            probe_interval: Duration::from_millis(200),
            direct_probe_timeout: Duration::from_millis(80),
            indirect_probe_count: 1,
            phi: PhiAccrualConfig {
                threshold: 100.0,
                ..PhiAccrualConfig::default()
            },
            ..SwimConfig::default()
        };
        let mut n1: SwimMembership<u32, ()> = SwimMembership::new(1, 1, addr(7101), (), cfg);
        n1.observe_peer(2, 1, addr(7102), (), Instant::from_millis(0));
        n1.observe_peer(3, 1, addr(7103), (), Instant::from_millis(0));

        let acts1 = n1.tick(Instant::from_millis(200));
        let Some(SwimAction::SendPing { target, seq, .. }) = acts1.into_iter().next() else {
            panic!("expected direct ping");
        };
        let acts2 = n1.tick(Instant::from_millis(290));
        assert!(
            acts2
                .iter()
                .any(|a| matches!(a, SwimAction::SendPingReq { target: t, seq: s, .. } if *t == target && *s == seq))
        );
        assert_eq!(n1.member(target).unwrap().status, MemberStatus::Suspect);

        let _ = n1.on_indirect_ack(seq, target, 1, true, Instant::from_millis(310));
        assert_eq!(n1.member(target).unwrap().status, MemberStatus::Alive);
    }

    #[test]
    fn manual_downing_never_auto_quarantines_while_timeout_policy_does() {
        let base_cfg = SwimConfig {
            probe_interval: Duration::from_millis(100),
            direct_probe_timeout: Duration::from_millis(50),
            phi: PhiAccrualConfig {
                threshold: 4.0,
                min_std_deviation: Duration::from_millis(10),
                acceptable_heartbeat_pause: Duration::from_millis(20),
                first_heartbeat_estimate: Duration::from_millis(50),
                ..PhiAccrualConfig::default()
            },
            ..SwimConfig::default()
        };
        let mut manual: SwimMembership<u32, ()> = SwimMembership::new(1, 1, addr(7201), (), base_cfg);
        manual.observe_peer(2, 1, addr(7202), (), Instant::from_millis(0));
        let _ = manual.tick(Instant::from_millis(10_000));
        assert_eq!(manual.member(2).unwrap().status, MemberStatus::Unreachable);
        assert!(!manual.is_quarantined(2, 1));

        let auto_cfg = SwimConfig {
            downing_policy: DowningPolicy::UnreachableTimeout(Duration::from_millis(500)),
            ..base_cfg
        };
        let mut auto: SwimMembership<u32, ()> = SwimMembership::new(1, 1, addr(7201), (), auto_cfg);
        auto.observe_peer(2, 1, addr(7202), (), Instant::from_millis(0));
        let _ = auto.tick(Instant::from_millis(2_000));
        assert_eq!(auto.member(2).unwrap().status, MemberStatus::Unreachable);
        let q_acts = auto.tick(Instant::from_millis(2_600));
        assert!(q_acts.iter().any(|a| matches!(
            a,
            SwimAction::QuarantinePeer {
                node_id: 2,
                node_epoch: 1
            }
        )));
        assert!(auto.is_quarantined(2, 1));
    }

    #[test]
    fn digest_is_bounded_to_max_digest_members() {
        let cfg = SwimConfig {
            max_digest_members: 4,
            ..SwimConfig::default()
        };
        let mut node: SwimMembership<u32, ()> = SwimMembership::new(1, 1, addr(7301), (), cfg);
        for id in 2u32..=20 {
            node.observe_peer(id, 1, addr(7300 + id as u16), (), Instant::from_millis(0));
        }
        let digest = node.build_digest();
        assert_eq!(digest.len(), 4);
        assert_eq!(digest[0].node_id, 1);
    }

    #[test]
    fn stateright_swim_refutation_and_monotonic_quarantine() {
        SwimStaterightModel
            .checker()
            .spawn_bfs()
            .join()
            .assert_properties();
    }
}
