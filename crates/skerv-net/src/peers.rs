//! Persistent bounded `peers.dat` store of verified (tried) peer addresses.
//!
//! Only peers with which an outbound connection handshake succeeded are stored here.
//! Entries carry a `last_seen` Unix timestamp and expire automatically after 30 days.

use libp2p::Multiaddr;
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Maximum persisted tried peers in `peers.dat`.
pub const MAX_PEER_BOOK_ENTRIES: usize = 2_048;
const MAX_PEER_BOOK_BYTES: usize = 1_048_576;
/// Expire tried peer addresses not seen in 30 days.
pub const PEER_EXPIRY_SECS: u64 = 30 * 24 * 3600;

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PeerBook {
    /// Verified multiaddr -> last successful connection Unix timestamp (seconds).
    pub tried: BTreeMap<String, u64>,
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
        let mut pb = bincode::serde::decode_from_slice::<Self, _>(&bytes, cfg)
            .map(|(pb, _)| pb)
            .unwrap_or_default();
        pb.prune_expired();
        pb
    }

    pub fn is_empty(&self) -> bool {
        self.tried.is_empty()
    }

    pub fn contains(&self, addr_str: &str) -> bool {
        self.tried.contains_key(addr_str)
    }

    pub fn prune_expired(&mut self) {
        let now = now_unix_secs();
        if now == 0 {
            return;
        }
        self.tried
            .retain(|_, ts| now.saturating_sub(*ts) <= PEER_EXPIRY_SECS);
    }

    /// Atomically persist `peers.dat` via temp-file + sync + rename.
    pub fn save<P: AsRef<Path>>(&self, path: P) -> std::io::Result<()> {
        use std::io::Write;
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let bytes = bincode::serde::encode_to_vec(self, bincode::config::standard())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        let mut tmp_os = path.as_os_str().to_os_string();
        tmp_os.push(".tmp");
        let tmp_path = std::path::PathBuf::from(tmp_os);
        let mut f = std::fs::File::create(&tmp_path)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp_path, path)
    }

    /// Record a peer address ONLY after a real connection handshake succeeded.
    pub fn record_tried(&mut self, addr: &Multiaddr) {
        let s = addr.to_string();
        if s.len() > 256 {
            return;
        }
        let now = now_unix_secs();
        if self.tried.contains_key(&s) {
            self.tried.insert(s, now);
            return;
        }
        self.prune_expired();
        if self.tried.len() >= MAX_PEER_BOOK_ENTRIES {
            let mut rng = rand::rng();
            let evict_idx = rng.random_range(0..self.tried.len());
            if let Some(victim) = self.tried.keys().nth(evict_idx).cloned() {
                self.tried.remove(&victim);
            }
        }
        self.tried.insert(s, now);
    }

    pub fn parsed_addrs(&self) -> Vec<Multiaddr> {
        let now = now_unix_secs();
        let mut addrs: Vec<Multiaddr> = self
            .tried
            .iter()
            .filter(|(_, ts)| now == 0 || now.saturating_sub(**ts) <= PEER_EXPIRY_SECS)
            .filter_map(|(s, _)| s.parse::<Multiaddr>().ok())
            .collect();
        let mut rng = rand::rng();
        for i in (1..addrs.len()).rev() {
            let j = rng.random_range(0..=i);
            addrs.swap(i, j);
        }
        addrs
    }
}
