//! Persistent bounded `peers.dat` peer book so the network remains alive indefinitely
//! even after initial bootstrap seed nodes are retired, without unbounded disk growth.

use libp2p::Multiaddr;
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

    pub fn save<P: AsRef<Path>>(&self, path: P) -> std::io::Result<()> {
        if let Some(parent) = path.as_ref().parent() {
            std::fs::create_dir_all(parent)?;
        }
        let bytes = bincode::serde::encode_to_vec(self, bincode::config::standard())
            .unwrap_or_default();
        std::fs::write(path, bytes)
    }

    pub fn add(&mut self, addr: &Multiaddr) {
        let s = addr.to_string();
        if s.len() > 256 {
            return;
        }
        if self.addresses.len() >= MAX_PEER_BOOK_ENTRIES && !self.addresses.contains(&s) {
            // Evict lexicographically oldest entry to stay strictly bounded forever
            if let Some(first) = self.addresses.iter().next().cloned() {
                self.addresses.remove(&first);
            }
        }
        self.addresses.insert(s);
    }

    pub fn parsed_addrs(&self) -> Vec<Multiaddr> {
        self.addresses
            .iter()
            .filter_map(|s| s.parse::<Multiaddr>().ok())
            .collect()
    }
}
