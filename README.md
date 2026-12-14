# `swim-gossip`

> [!WARNING]
> **NB: Beta software — use with caution.** This crate is in beta and under active development; public APIs and interfaces may change without further notice prior to `1.0`.

Pure-Rust, runtime-agnostic, **`#![no_std]` + `alloc`**, **zero-dependency** sans-IO **SWIM gossip membership**, **Hayashibara Phi-accrual failure detector**, and **monotonic epoch quarantine table**.

`#![forbid(unsafe_code)]` · Zero dependencies · Deterministic sans-IO state machines ready for Glommio `io_uring`, Tokio, `smol`, embedded targets, deterministic simulation (DST), and Stateright exhaustive model checking.

---

## Features

- **Strict CP/AP liveness separation:** Separates reversible **advisory liveness** (`Alive <-> Suspect <-> Unreachable`) driven by SWIM + Phi-accrual from irreversible, monotonic **authoritative quarantine** (`Quarantined` per `(node_id, node_epoch)`).
  - `DowningPolicy::Manual` (CP default): gossip never unilaterally quarantines nodes; an external quorum authority (such as [`raft-fsm`](https://github.com/slipstreamhq/raft-core)) or operator commits quarantine via `SwimMembership::quarantine_node`.
  - `DowningPolicy::UnreachableTimeout(Duration)` (dev/AP): auto-quarantines continuously unreachable peer incarnations after a grace window.
- **Full SWIM protocol:** Periodic direct probes (`SendPing`), indirect proxy escalation (`SendPingReq` to `k` random live proxies), bounded piggybacked member digests, and incarnation-number refutation of false suspicions.
- **Pure `#![no_std]` Hayashibara Phi-accrual detector (`PhiAccrualDetector`):** Bounded sliding inter-arrival window, configurable `min_std_deviation` and `acceptable_heartbeat_pause`, no `libm` dependency.
- **Bounded monotonic `QuarantineTable<N>`:** Permanently fences quarantined `(node_id, epoch)` watermarks while allowing freshly restarted nodes with strictly higher `node_epoch` to rejoin cleanly.
- **Generic over node ID `N` and peer metadata `M`:** Defaults to `SwimMembership<u32, ()>` or parameterize with custom IDs and metadata (e.g. shard counts, rack IDs, weights).

---

## Quick Start

```rust
use core::net::{IpAddr, Ipv4Addr, SocketAddr};
use swim_gossip::{Instant, SwimConfig, SwimMembership};

let addr1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7001);
let addr2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7002);

let mut node1: SwimMembership<u32, u16> =
    SwimMembership::new(1, 1, addr1, 4, SwimConfig::default());
let _actions = node1.observe_peer(2, 1, addr2, 4, Instant::from_nanos(0));
let _probe_actions = node1.tick(Instant::from_millis(250));
```

---

## Verification

```bash
cargo test
cargo clippy --all-targets -- -D warnings
```

Includes unit tests, multi-node deterministic simulation tests, and an exhaustive **Stateright BFS** model checking SWIM discovery, incarnation refutation, indirect probe recovery, and irreversible monotonic quarantine.

---

## License

Dual-licensed under either [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT) at your option.
