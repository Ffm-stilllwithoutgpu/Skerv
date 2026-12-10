//! Anti-Eclipse peer admission guard & Bitcoin-Core-style Peer Misbehavior Scorer:
//! - Enforces at most 1 outbound peer per IPv4 `/16` subnet (`MAX_OUTBOUND_PEERS = 16`).
//! - Enforces strict inbound limits (`MAX_INBOUND_PEERS = 64`, max `2` per non-loopback `/16`).
//! - Strictly isolates Tor/I2P onion peers from clearnet peers so an attacker cannot
//!   correlate a node's clearnet IP with its hidden-service identity.
//! - Tracks per-peer misbehavior penalties and auto-bans abusive peers for 24 hours.

use libp2p::{multiaddr::Protocol, Multiaddr, PeerId};
use skerv_core::{
    MAX_INBOUND_PEERS, MAX_INBOUND_PER_SLASH16, MAX_OUTBOUND_PEERS, PEER_BAN_DURATION_SECS,
    PEER_BAN_THRESHOLD,
};
use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

const MAX_TRACKED_BAN_ENTRIES: usize = 10_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerClass {
    Clearnet,
    OnionOrI2p,
}

pub fn classify_multiaddr(addr: &Multiaddr) -> PeerClass {
    for proto in addr.iter() {
        match proto {
            Protocol::Onion(_, _) | Protocol::Onion3(_) => return PeerClass::OnionOrI2p,
            Protocol::Dns(ref name) | Protocol::Dns4(ref name) | Protocol::Dns6(ref name) => {
                if name.ends_with(".onion") || name.ends_with(".i2p") {
                    return PeerClass::OnionOrI2p;
                }
            }
            _ => {}
        }
    }
    PeerClass::Clearnet
}

pub fn extract_ipv4(addr: &Multiaddr) -> Option<Ipv4Addr> {
    for proto in addr.iter() {
        if let Protocol::Ip4(ip) = proto {
            return Some(ip);
        }
    }
    None
}

pub fn extract_ipv4_slash16(addr: &Multiaddr) -> Option<[u8; 2]> {
    extract_ipv4(addr).map(ipv4_slash16)
}

pub fn ipv4_slash16(ip: Ipv4Addr) -> [u8; 2] {
    let octets = ip.octets();
    [octets[0], octets[1]]
}

/// Tracks active outbound & inbound peers and enforces Anti-Eclipse / Anti-FD-Exhaustion invariants.
#[derive(Debug)]
pub struct PeerGuard {
    /// If true, node operates in strict Tor/I2P isolation mode and refuses clearnet outbound dials.
    tor_only: bool,
    /// Map of IPv4 `/16` prefix -> outbound PeerId (max 1 outbound peer per `/16`).
    outbound_slash16: HashMap<[u8; 2], PeerId>,
    /// Set of active onion/I2P outbound peers.
    outbound_onion: HashSet<PeerId>,
    /// All active outbound peers (capped at `MAX_OUTBOUND_PEERS`).
    outbound_all: HashSet<PeerId>,
    /// All active inbound peers (capped at `MAX_INBOUND_PEERS`).
    inbound_all: HashSet<PeerId>,
    /// Map of non-loopback IPv4 `/16` prefix -> inbound PeerIds (capped at `MAX_INBOUND_PER_SLASH16`).
    inbound_slash16: HashMap<[u8; 2], HashSet<PeerId>>,
}

impl PeerGuard {
    pub fn new(tor_only: bool) -> Self {
        Self {
            tor_only,
            outbound_slash16: HashMap::new(),
            outbound_onion: HashSet::new(),
            outbound_all: HashSet::new(),
            inbound_all: HashSet::new(),
            inbound_slash16: HashMap::new(),
        }
    }

    /// Check whether an outbound dial to `(peer_id, addr)` is allowed under Anti-Eclipse rules.
    pub fn can_dial_outbound(&self, peer_id: &PeerId, addr: &Multiaddr) -> bool {
        if !self.outbound_all.contains(peer_id) && self.outbound_all.len() >= MAX_OUTBOUND_PEERS {
            return false;
        }
        let class = classify_multiaddr(addr);
        match (self.tor_only, class) {
            // Tor/I2P mode strictly refuses clearnet dials to prevent correlation.
            (true, PeerClass::Clearnet) => return false,
            // Clearnet mode isolates Tor/I2P peers unless explicitly enabled.
            (false, PeerClass::OnionOrI2p) => return false,
            _ => {}
        }

        if let Some(prefix) = extract_ipv4_slash16(addr) {
            if let Some(existing) = self.outbound_slash16.get(&prefix) {
                if existing != peer_id {
                    return false;
                }
            }
        }
        true
    }

    /// Record an accepted outbound connection.
    pub fn register_outbound(&mut self, peer_id: PeerId, addr: &Multiaddr) -> bool {
        if !self.can_dial_outbound(&peer_id, addr) {
            return false;
        }
        self.outbound_all.insert(peer_id);
        if classify_multiaddr(addr) == PeerClass::OnionOrI2p {
            self.outbound_onion.insert(peer_id);
        } else if let Some(prefix) = extract_ipv4_slash16(addr) {
            self.outbound_slash16.insert(prefix, peer_id);
        }
        true
    }

    /// Record an accepted inbound connection while enforcing global and per-`/16` anti-Sybil caps.
    pub fn register_inbound(&mut self, peer_id: PeerId, addr: &Multiaddr) -> bool {
        if self.inbound_all.contains(&peer_id) {
            return true;
        }
        if self.inbound_all.len() >= MAX_INBOUND_PEERS {
            return false;
        }
        // In clearnet mode, cap inbound peers per public IPv4 /16 subnet (Tor HiddenServicePort
        // always arrives over 127.0.0.1 loopback, so skip per-/16 cap for loopback/Tor).
        if !self.tor_only {
            if let Some(ip) = extract_ipv4(addr) {
                if !ip.is_loopback() {
                    let prefix = ipv4_slash16(ip);
                    let set = self.inbound_slash16.entry(prefix).or_default();
                    if set.len() >= MAX_INBOUND_PER_SLASH16 {
                        return false;
                    }
                    set.insert(peer_id);
                }
            }
        }
        self.inbound_all.insert(peer_id);
        true
    }

    /// Remove a disconnected peer from both outbound and inbound tracking tables.
    pub fn unregister_peer(&mut self, peer_id: &PeerId) {
        self.outbound_all.remove(peer_id);
        self.outbound_onion.remove(peer_id);
        self.outbound_slash16.retain(|_, p| p != peer_id);
        self.inbound_all.remove(peer_id);
        self.inbound_slash16.retain(|_, peers| {
            peers.remove(peer_id);
            !peers.is_empty()
        });
    }
}

/// Per-peer misbehavior scorer with automatic 24-hour bans (Bitcoin Core standard).
#[derive(Debug, Default)]
pub struct PeerScorer {
    scores: HashMap<PeerId, u32>,
    banned_until: HashMap<PeerId, Instant>,
}

impl PeerScorer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add `penalty` misbehavior points to `peer`. Returns `true` if the peer crossed
    /// `PEER_BAN_THRESHOLD` and is now banned for `PEER_BAN_DURATION_SECS` (24 hours).
    pub fn penalize(&mut self, peer: PeerId, penalty: u32) -> bool {
        self.prune_expired();
        if self.scores.len() >= MAX_TRACKED_BAN_ENTRIES && !self.scores.contains_key(&peer) {
            self.scores.clear();
        }
        let entry = self.scores.entry(peer).or_insert(0);
        *entry = entry.saturating_add(penalty);
        if *entry >= PEER_BAN_THRESHOLD {
            self.scores.remove(&peer);
            if self.banned_until.len() >= MAX_TRACKED_BAN_ENTRIES {
                // Evict earliest expiring ban to stay strictly bounded in RAM
                if let Some((&oldest_peer, _)) =
                    self.banned_until.iter().min_by_key(|(_, exp)| **exp)
                {
                    self.banned_until.remove(&oldest_peer);
                }
            }
            self.banned_until
                .insert(peer, Instant::now() + Duration::from_secs(PEER_BAN_DURATION_SECS));
            return true;
        }
        false
    }

    /// Check whether `peer` is currently banned (automatically expires stale bans).
    pub fn is_banned(&mut self, peer: &PeerId) -> bool {
        if let Some(&until) = self.banned_until.get(peer) {
            if Instant::now() < until {
                return true;
            }
            self.banned_until.remove(peer);
        }
        false
    }

    fn prune_expired(&mut self) {
        let now = Instant::now();
        self.banned_until.retain(|_, &mut until| now < until);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_anti_eclipse_slash16_inbound_caps_and_peer_banning() {
        let mut guard = PeerGuard::new(false);
        let p1 = PeerId::random();
        let p2 = PeerId::random();
        let p3 = PeerId::random();
        let a1: Multiaddr = "/ip4/203.0.113.10/udp/19471/quic-v1".parse().unwrap();
        let a2: Multiaddr = "/ip4/203.0.113.99/udp/19471/quic-v1".parse().unwrap();
        let a3: Multiaddr = "/ip4/198.51.100.5/udp/19471/quic-v1".parse().unwrap();

        assert!(guard.register_outbound(p1, &a1));
        // Second outbound peer in same /16 subnet rejected!
        assert!(!guard.register_outbound(p2, &a2));
        // Outbound peer in different /16 subnet accepted!
        assert!(guard.register_outbound(p2, &a3));

        // Inbound cap: max 2 per public /16 subnet
        let i1 = PeerId::random();
        let i2 = PeerId::random();
        let i3 = PeerId::random();
        assert!(guard.register_inbound(i1, &a1));
        assert!(guard.register_inbound(i2, &a2));
        assert!(!guard.register_inbound(i3, &a2));
        guard.unregister_peer(&i1);
        assert!(guard.register_inbound(i3, &a2));

        // Tor-only mode rejects clearnet dials and accepts .onion dials
        let tor_guard = PeerGuard::new(true);
        let onion: Multiaddr = "/dns/skervexample.onion/tcp/19471".parse().unwrap();
        assert!(!tor_guard.can_dial_outbound(&p1, &a1));
        assert!(tor_guard.can_dial_outbound(&p1, &onion));

        // Misbehavior scorer auto-bans at threshold (100 points)
        let mut scorer = PeerScorer::new();
        assert!(!scorer.penalize(p3, 50));
        assert!(!scorer.is_banned(&p3));
        assert!(scorer.penalize(p3, 50));
        assert!(scorer.is_banned(&p3));
    }
}
