//! Persistent bounded `peers.dat` peer book so the network remains alive indefinitely
//! even after initial bootstrap seed nodes are retired, without unbounded disk growth.

use libp2p::Multiaddr;
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::Path;

/// Maximum persisted peers in `peers.dat` (prevents unbounded growth over decades).
pub const MAX_PEER_BOOK_ENTRIES: usize = 2_048;
const MAX_PEER_BOOK_BYTES: usize = 1_048_576;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PeerBook {
    pub addresses: BTreeSet<String>,
}

impl PeerBook {
    pub fn load<P: AsRef<Path>>(path: P) -> Self {
        let Ok(bytes) = std::fs::read(path) else {
            return Self::default();
        };
        if bytes.len() > MAX_PEER_BOOK_BYTES {
            return Self::default();
        }
        let cfg = bincode::config::standard().with_limit::<MAX_PEER_BOOK_BYTES>();
        bincode::serde::decode_from_slice(&bytes, cfg)
            .map(|(pb, _)| pb)
            .unwrap_or_default()
    }

    /// Atomically persist `peers.dat` via temp-file + rename so crashes never truncate the peer book.
    pub fn save<P: AsRef<Path>>(&self, path: P) -> std::io::Result<()> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let bytes = bincode::serde::encode_to_vec(self, bincode::config::standard())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        let tmp_path = path.with_extension("dat.tmp");
        std::fs::write(&tmp_path, bytes)?;
        std::fs::rename(&tmp_path, path)
    }

    pub fn add(&mut self, addr: &Multiaddr) {
        let s = addr.to_string();
        if s.len() > 256 || self.addresses.contains(&s) {
            return;
        }
        if self.addresses.len() >= MAX_PEER_BOOK_ENTRIES {
            // Randomized eviction defeats lexicographic eclipse poisoning!
            let mut rng = rand::rng();
            let evict_idx = rng.random_range(0..self.addresses.len());
            if let Some(victim) = self.addresses.iter().nth(evict_idx).cloned() {
                self.addresses.remove(&victim);
            }
        }
        self.addresses.insert(s);
    }

    pub fn parsed_addrs(&self) -> Vec<Multiaddr> {
        let mut addrs: Vec<Multiaddr> = self
            .addresses
            .iter()
            .filter_map(|s| s.parse::<Multiaddr>().ok())
            .collect();
        // Fisher-Yates shuffle so dialing & PEX sampling are never lexicographically biased
        let mut rng = rand::rng();
        for i in (1..addrs.len()).rev() {
            let j = rng.random_range(0..=i);
            addrs.swap(i, j);
        }
        addrs
    }
}
