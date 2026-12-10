//! Skerv Production RandomX Proof-of-Work Engine (powered by upstream C++ RandomX via `randomx-rs`).
//!
//! - Domain-separated seed: `BLAKE3("SKERV_MAINNET_RANDOMX_V1" || seed_block_hash)`
//!   (prevents cross-mining from Monero / NiceHash farms).
//! - Epoch length: 2,048 blocks (~2.84 days) with a 64-block lag to avoid dataset rebuilds
//!   during shallow chain reorganizations.
//! - **2-Epoch LRU Cache (`Light` mode)**: retains both current and previous RandomX caches
//!   simultaneously (~512 MiB total) so fork/boundary blocks can never thrash the node cache.
//! - `Fast` mode (~2.1 GiB full dataset): dedicated to `skrv-miner` for maximum CPU hashrate.

use randomx_rs::{RandomXCache, RandomXDataset, RandomXFlag, RandomXVM};
use skerv_core::{BlockHeader, Hash, Network, RANDOMX_EPOCH_BLOCKS, RANDOMX_EPOCH_LAG};
use std::sync::{Arc, RwLock};

/// Compute the seed block height for a given block height:
/// - Epoch switches every 2,048 blocks with a 64-block lag.
/// - For heights <= 2,048 + 64, seed height is 0 (Genesis).
pub fn derive_seed_height(height: u64) -> u64 {
    if height <= RANDOMX_EPOCH_BLOCKS + RANDOMX_EPOCH_LAG {
        return 0;
    }
    let shifted = height - RANDOMX_EPOCH_LAG - 1;
    (shifted / RANDOMX_EPOCH_BLOCKS) * RANDOMX_EPOCH_BLOCKS
}

/// Compute the domain-separated RandomX seed key:
/// `BLAKE3(network.randomx_domain() || seed_block_hash)`
pub fn derive_seed_key(network: Network, seed_block_hash: &Hash) -> Hash {
    Hash::blake3_domain(network.randomx_domain(), seed_block_hash.as_bytes())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PowMode {
    /// ~256 MiB cache per epoch (up to 2 epochs cached) — ideal for `skrvd` verification.
    Light,
    /// ~2.1 GiB full dataset — maximum CPU mining speed (`skrv-miner`).
    Fast,
}

struct EpochState {
    seed_key: Hash,
    flags: RandomXFlag,
    cache: Option<RandomXCache>,
    dataset: Option<RandomXDataset>,
}

// SAFETY: Upstream RandomX C++ guarantees that an initialized `randomx_cache` and
// `randomx_dataset` are strictly immutable and read-only, and may be safely shared
// concurrently across threads to instantiate independent per-thread `RandomXVM`s.
unsafe impl Send for EpochState {}
unsafe impl Sync for EpochState {}

/// Reusable per-thread RandomX VM handle for high-throughput mining loops.
pub struct RandomXWorker {
    vm: RandomXVM,
    _epoch_keepalive: Arc<EpochState>,
}

impl RandomXWorker {
    pub fn hash_header(&self, header: &BlockHeader) -> Hash {
        let preimage = header.pow_preimage();
        let digest = self
            .vm
            .calculate_hash(&preimage)
            .expect("RandomX hash calculation failed");
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&digest[..32]);
        Hash(arr)
    }
}

/// Thread-safe upstream C++ RandomX PoW engine with anti-thrashing 2-epoch LRU caching.
pub struct RandomXEngine {
    mode: PowMode,
    max_cached_epochs: usize,
    /// Most-recently-used epoch states (index 0 is hottest).
    epochs: RwLock<Vec<Arc<EpochState>>>,
}

impl RandomXEngine {
    pub fn new(mode: PowMode) -> Self {
        let max_cached_epochs = match mode {
            PowMode::Light => 2,
            PowMode::Fast => 1,
        };
        Self {
            mode,
            max_cached_epochs,
            epochs: RwLock::new(Vec::with_capacity(max_cached_epochs)),
        }
    }

    /// Retrieve or initialize the `EpochState` for `seed_key` using a 2-epoch LRU cache.
    fn get_or_init_epoch(&self, seed_key: Hash) -> Arc<EpochState> {
        // Fast read-lock path
        {
            let guard = self.epochs.read().unwrap_or_else(|e| e.into_inner());
            if let Some(ep) = guard.iter().find(|e| e.seed_key == seed_key) {
                return Arc::clone(ep);
            }
        }

        // Build outside write lock? Better to serialize builds under write lock so concurrent
        // peers don't allocate duplicate 256 MiB caches simultaneously.
        let mut guard = self.epochs.write().unwrap_or_else(|e| e.into_inner());
        if let Some(pos) = guard.iter().position(|e| e.seed_key == seed_key) {
            if pos > 0 {
                guard.swap(0, pos);
            }
            return Arc::clone(&guard[0]);
        }

        let mut flags = RandomXFlag::get_recommended_flags();
        if self.mode == PowMode::Fast {
            flags |= RandomXFlag::FLAG_FULL_MEM;
        }

        let cache = RandomXCache::new(flags, seed_key.as_bytes())
            .expect("failed to allocate RandomX cache");

        let (cache_opt, dataset_opt) = match self.mode {
            PowMode::Light => (Some(cache), None),
            PowMode::Fast => {
                let dataset = RandomXDataset::new(flags, cache, 0)
                    .expect("failed to allocate 2.1 GiB RandomX fast dataset");
                (None, Some(dataset))
            }
        };

        let ep = Arc::new(EpochState {
            seed_key,
            flags,
            cache: cache_opt,
            dataset: dataset_opt,
        });
        guard.insert(0, Arc::clone(&ep));
        if guard.len() > self.max_cached_epochs {
            guard.truncate(self.max_cached_epochs);
        }
        ep
    }

    /// Ensure `seed_key` is warm in the LRU cache.
    pub fn ensure_seed(&self, seed_key: Hash) {
        let _ = self.get_or_init_epoch(seed_key);
    }

    /// Spawn a dedicated thread-local `RandomXWorker` bound to `seed_key`'s cache/dataset.
    pub fn create_worker(&self, seed_key: Hash) -> RandomXWorker {
        let ep = self.get_or_init_epoch(seed_key);
        let vm = RandomXVM::new(ep.flags, ep.cache.clone(), ep.dataset.clone())
            .expect("failed to initialize RandomX VM");
        RandomXWorker {
            vm,
            _epoch_keepalive: ep,
        }
    }

    /// Compute the 32-byte RandomX PoW hash for a block header under `seed_key`.
    pub fn hash_header(&self, header: &BlockHeader, seed_key: Hash) -> Hash {
        let worker = self.create_worker(seed_key);
        worker.hash_header(header)
    }

    /// Check if `header` satisfies its own `target` under `seed_key`.
    pub fn verify_header(&self, header: &BlockHeader, seed_key: Hash) -> bool {
        let pow_hash = self.hash_header(header, seed_key);
        pow_hash.top_u128() <= header.target
    }

    /// Return the number of currently resident RandomX epochs (for testing/telemetry).
    pub fn cached_epoch_count(&self) -> usize {
        self.epochs.read().unwrap_or_else(|e| e.into_inner()).len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use skerv_core::genesis_block;

    #[test]
    fn test_real_randomx_epoch_lag_lru_and_determinism() {
        assert_eq!(derive_seed_height(0), 0);
        assert_eq!(derive_seed_height(2048), 0);
        assert_eq!(derive_seed_height(2048 + 64), 0);
        assert_eq!(derive_seed_height(2048 + 65), 2048);
        assert_eq!(derive_seed_height(4096 + 65), 4096);

        let genesis = genesis_block(Network::Testnet);
        let seed_key_1 = derive_seed_key(Network::Testnet, &genesis.header.hash());
        let seed_key_2 = derive_seed_key(Network::Testnet, &Hash::blake3(b"epoch-2-seed"));

        // Real C++ RandomX Light-mode verification + 2-epoch anti-thrashing LRU check
        let light = RandomXEngine::new(PowMode::Light);
        let h1 = light.hash_header(&genesis.header, seed_key_1);
        let h2 = light.hash_header(&genesis.header, seed_key_1);
        assert_eq!(h1, h2);
        assert_ne!(h1, Hash::ZERO);
        assert_eq!(light.cached_epoch_count(), 1);

        let h_ep2 = light.hash_header(&genesis.header, seed_key_2);
        assert_ne!(h_ep2, h1);
        assert_eq!(light.cached_epoch_count(), 2);

        // Switching back to seed_key_1 hits the 2-epoch LRU cache without eviction
        assert_eq!(light.hash_header(&genesis.header, seed_key_1), h1);
        assert_eq!(light.cached_epoch_count(), 2);
    }
}
