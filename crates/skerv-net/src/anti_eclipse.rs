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
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

const MAX_TRACKED_BAN_ENTRIES: usize = 10_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerClass {
    Clearnet,
    OnionOrI2p,
}

pub fn classify_multiaddr(addr: &Multiaddr) -> PeerClass {
    let mut has_onion = false;
    let mut has_clearnet = false;
    for proto in addr.iter() {
        match proto {
            Protocol::Onion(_, _) | Protocol::Onion3(_) => has_onion = true,
            Protocol::Dns(ref name) | Protocol::Dns4(ref name) | Protocol::Dns6(ref name) => {
                let norm = name.trim_end_matches('.').to_ascii_lowercase();
                if norm.ends_with(".onion") || norm.ends_with(".i2p") {
                    has_onion = true;
                } else {
                    has_clearnet = true;
                }
            }
            Protocol::Ip4(_) | Protocol::Ip6(_) => has_clearnet = true,
            _ => {}
        }
    }
    if has_onion && !has_clearnet {
        PeerClass::OnionOrI2p
    } else {
        PeerClass::Clearnet
    }
}

/// Returns `true` only for clean, unambiguous single-network-layer routable multiaddrs
/// (rejects multi-protocol crafted addresses like `/onion3/.../ip4/.../tcp/...`, `/memory/...`,
/// and private/loopback IPs for PEX poisoning prevention).
pub fn is_valid_pex_addr(addr: &Multiaddr, tor_only: bool) -> bool {
    is_valid_pex_addr_with_proxy(addr, tor_only, tor_only)
}

/// Same as `is_valid_pex_addr`, additionally permitting `.onion`/`.i2p` addresses when a
/// SOCKS5 proxy is configured without `tor_only`.
pub fn is_valid_pex_addr_with_proxy(addr: &Multiaddr, tor_only: bool, has_proxy: bool) -> bool {
    let mut net_count: usize = 0;
    let mut port_count: usize = 0;
    let mut is_hidden = false;
    let mut is_clearnet = false;

    for proto in addr.iter() {
        match proto {
            Protocol::Onion3(_) | Protocol::Onion(_, _) => {
                if !tor_only && !has_proxy {
                    return false;
                }
                net_count += 1;
                port_count += 1;
                is_hidden = true;
            }
            Protocol::Dns(ref name) | Protocol::Dns4(ref name) | Protocol::Dns6(ref name) => {
                let norm = name.trim_end_matches('.').to_ascii_lowercase();
                let hidden = norm.ends_with(".onion") || norm.ends_with(".i2p");
                if hidden {
                    if !tor_only && !has_proxy {
                        return false;
                    }
                    is_hidden = true;
                } else {
                    if tor_only {
                        return false;
                    }
                    is_clearnet = true;
                }
                net_count += 1;
            }
            Protocol::Ip4(ip) => {
                if tor_only
                    || ip.is_loopback()
                    || ip.is_private()
                    || ip.is_unspecified()
                    || ip.is_link_local()
                    || ip.is_multicast()
                {
                    return false;
                }
                net_count += 1;
                is_clearnet = true;
            }
            Protocol::Ip6(ip) => {
                if tor_only
                    || ip.is_loopback()
                    || ip.is_unspecified()
                    || ip.is_multicast()
                    || (ip.segments()[0] & 0xfe00) == 0xfc00
                    || (ip.segments()[0] & 0xffc0) == 0xfe80
                {
                    return false;
                }
                net_count += 1;
                is_clearnet = true;
            }
            Protocol::Tcp(p) | Protocol::Udp(p) => {
                if p == 0 {
                    return false;
                }
                port_count += 1;
            }
            Protocol::QuicV1 | Protocol::P2p(_) => {}
            _ => return false,
        }
    }

    net_count == 1 && port_count == 1 && !(is_hidden && is_clearnet)
}

pub fn extract_ipv4(addr: &Multiaddr) -> Option<Ipv4Addr> {
    for proto in addr.iter() {
        if let Protocol::Ip4(ip) = proto {
            return Some(ip);
        }
    }
    None
}

pub fn extract_ipv6(addr: &Multiaddr) -> Option<Ipv6Addr> {
    for proto in addr.iter() {
        if let Protocol::Ip6(ip) = proto {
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

pub fn extract_ipv6_slash48(addr: &Multiaddr) -> Option<[u8; 6]> {
    extract_ipv6(addr).map(|ip| {
        let o = ip.octets();
        [o[0], o[1], o[2], o[3], o[4], o[5]]
    })
}

/// Network subnet key for both IPv4 `/16` and IPv6 `/48` anti-eclipse enforcement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SubnetKey {
    V4([u8; 2]),
    V6([u8; 6]),
}

pub fn extract_subnet_key(addr: &Multiaddr) -> Option<SubnetKey> {
    if let Some(ip) = extract_ipv4(addr) {
        if !ip.is_loopback() {
            return Some(SubnetKey::V4(ipv4_slash16(ip)));
        }
    }
    if let Some(ip) = extract_ipv6(addr) {
        if !ip.is_loopback() {
            let o = ip.octets();
            return Some(SubnetKey::V6([o[0], o[1], o[2], o[3], o[4], o[5]]));
        }
    }
    None
}

/// Tracks active outbound & inbound peers and enforces Anti-Eclipse / Anti-FD-Exhaustion invariants.
#[derive(Debug)]
pub struct PeerGuard {
    /// If true, node operates in strict Tor/I2P isolation mode and refuses clearnet outbound dials.
    tor_only: bool,
    /// If true, allows dialing `.onion`/`.i2p` via configured SOCKS5 proxy even without `tor_only`.
    has_socks5_proxy: bool,
    /// Map of IPv4 `/16` or IPv6 `/48` prefix -> outbound PeerId (max 1 outbound peer per subnet).
    outbound_subnets: HashMap<SubnetKey, PeerId>,
    /// Set of active onion/I2P outbound peers.
    outbound_onion: HashSet<PeerId>,
    /// All active outbound peers (capped at `MAX_OUTBOUND_PEERS`).
    outbound_all: HashSet<PeerId>,
    /// All active inbound peers (capped at `MAX_INBOUND_PEERS`).
    inbound_all: HashSet<PeerId>,
    /// Map of public IPv4 `/16` or IPv6 `/48` prefix -> inbound PeerIds (capped at `MAX_INBOUND_PER_SLASH16`).
    inbound_subnets: HashMap<SubnetKey, HashSet<PeerId>>,
}

impl PeerGuard {
    pub fn new(tor_only: bool) -> Self {
        Self::with_proxy(tor_only, false)
    }

    pub fn with_proxy(tor_only: bool, has_socks5_proxy: bool) -> Self {
        Self {
            tor_only,
            has_socks5_proxy,
            outbound_subnets: HashMap::new(),
            outbound_onion: HashSet::new(),
            outbound_all: HashSet::new(),
            inbound_all: HashSet::new(),
            inbound_subnets: HashMap::new(),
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
            // Clearnet mode without proxy refuses onion targets.
            (false, PeerClass::OnionOrI2p) if !self.has_socks5_proxy => return false,
            _ => {}
        }

        if let Some(prefix) = extract_subnet_key(addr) {
            if let Some(existing) = self.outbound_subnets.get(&prefix) {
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
        } else if let Some(prefix) = extract_subnet_key(addr) {
            self.outbound_subnets.insert(prefix, peer_id);
        }
        true
    }

    /// Record an accepted inbound connection while enforcing global and per-subnet anti-Sybil caps.
    pub fn register_inbound(&mut self, peer_id: PeerId, addr: &Multiaddr) -> bool {
        if self.inbound_all.contains(&peer_id) {
            return true;
        }
        if self.inbound_all.len() >= MAX_INBOUND_PEERS {
            return false;
        }
        if !self.tor_only {
            if let Some(prefix) = extract_subnet_key(addr) {
                let set = self.inbound_subnets.entry(prefix).or_default();
                if set.len() >= MAX_INBOUND_PER_SLASH16 {
                    return false;
                }
                set.insert(peer_id);
            }
        }
        self.inbound_all.insert(peer_id);
        true
    }

    /// Remove a disconnected peer from both outbound and inbound tracking tables.
    pub fn unregister_peer(&mut self, peer_id: &PeerId) {
        self.outbound_all.remove(peer_id);
        self.outbound_onion.remove(peer_id);
        self.outbound_subnets.retain(|_, p| p != peer_id);
        self.inbound_all.remove(peer_id);
        self.inbound_subnets.retain(|_, peers| {
            peers.remove(peer_id);
            !peers.is_empty()
        });
    }
}

/// Per-peer AND per-IP misbehavior scorer with automatic 24-hour bans (prevents PeerId rotation evasion).
#[derive(Debug, Default)]
pub struct PeerScorer {
    scores: HashMap<PeerId, u32>,
    banned_until: HashMap<PeerId, Instant>,
    banned_ips: HashMap<String, Instant>,
}

impl PeerScorer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add `penalty` misbehavior points to `peer` (and optional public IP string).
    /// Returns `true` if the peer crossed `PEER_BAN_THRESHOLD` and is now banned for 24 hours.
    pub fn penalize(&mut self, peer: PeerId, penalty: u32) -> bool {
        self.penalize_with_ip(peer, None, penalty)
    }

    pub fn penalize_with_ip(&mut self, peer: PeerId, ip: Option<&str>, penalty: u32) -> bool {
        self.prune_expired();
        if self.scores.len() >= MAX_TRACKED_BAN_ENTRIES && !self.scores.contains_key(&peer) {
            // Evict lowest-score entry instead of wiping all tracked misbehavior!
            if let Some((&min_p, _)) = self.scores.iter().min_by_key(|(_, s)| **s) {
                self.scores.remove(&min_p);
            }
        }
        let entry = self.scores.entry(peer).or_insert(0);
        *entry = entry.saturating_add(penalty);
        if *entry >= PEER_BAN_THRESHOLD {
            self.scores.remove(&peer);
            let exp = Instant::now() + Duration::from_secs(PEER_BAN_DURATION_SECS);
            if self.banned_until.len() >= MAX_TRACKED_BAN_ENTRIES {
                if let Some((&oldest_peer, _)) =
                    self.banned_until.iter().min_by_key(|(_, e)| **e)
                {
                    self.banned_until.remove(&oldest_peer);
                }
            }
            self.banned_until.insert(peer, exp);
            if let Some(ip_str) = ip {
                if self.banned_ips.len() >= MAX_TRACKED_BAN_ENTRIES {
                    if let Some(oldest_ip) = self
                        .banned_ips
                        .iter()
                        .min_by_key(|(_, e)| **e)
                        .map(|(k, _)| k.clone())
                    {
                        self.banned_ips.remove(&oldest_ip);
                    }
                }
                self.banned_ips.insert(ip_str.to_string(), exp);
            }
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

    pub fn is_ip_banned(&mut self, ip: &str) -> bool {
        if let Some(&until) = self.banned_ips.get(ip) {
            if Instant::now() < until {
                return true;
            }
            self.banned_ips.remove(ip);
        }
        false
    }

    fn prune_expired(&mut self) {
        let now = Instant::now();
        self.banned_until.retain(|_, &mut until| now < until);
        self.banned_ips.retain(|_, &mut until| now < until);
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

        // Crafted multi-protocol address (/dns/x.onion/ip4/clearnet/tcp/19471) MUST be rejected!
        let crafted: Multiaddr = "/dns/skervexample.onion/ip4/203.0.113.5/tcp/19471"
            .parse()
            .unwrap();
        assert_eq!(classify_multiaddr(&crafted), PeerClass::Clearnet);
        assert!(!is_valid_pex_addr(&crafted, true));
        assert!(!is_valid_pex_addr(&crafted, false));
        assert!(!tor_guard.can_dial_outbound(&p1, &crafted));

        // Misbehavior scorer auto-bans at threshold (100 points)
        let mut scorer = PeerScorer::new();
        assert!(!scorer.penalize(p3, 50));
        assert!(!scorer.is_banned(&p3));
        assert!(scorer.penalize(p3, 50));
        assert!(scorer.is_banned(&p3));
    }
}
