//! Skerv RandomX Proof-of-Work engine (`randomx-rs`).
//!
//! - Domain-separated seed: `BLAKE3("SKERV_MAINNET_RANDOMX_V1" || seed_block_hash)`.
//! - Epoch length: 2,048 blocks with a 64-block lag.
//! - 2-epoch LRU cache in `Light` mode (~512 MiB) and 1-epoch dataset in `Fast` mode (~2.1 GiB).

use randomx_rs::{RandomXCache, RandomXDataset, RandomXFlag, RandomXVM};
use skerv_core::{BlockHeader, Hash, Network, RANDOMX_EPOCH_BLOCKS, RANDOMX_EPOCH_LAG};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex, RwLock,
};

const MAX_POOLED_VMS_PER_EPOCH: usize = 8;

/// Wrapper allowing idle `RandomXVM` instances to be pooled inside their owning `EpochState`
/// under a `Mutex` so evicting an epoch immediately releases all VM/cache/dataset memory.
struct PooledVm(RandomXVM);

// SAFETY: Upstream RandomX `randomx_vm` owns only heap state (scratchpad + registers + immutable
// cache/dataset pointers) and uses no thread-local state; exclusive access is enforced by `Mutex`.
unsafe impl Send for PooledVm {}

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
    last_used: AtomicU64,
    vm_pool: Mutex<Vec<PooledVm>>,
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
    pub fn try_hash_header(&self, header: &BlockHeader) -> Result<Hash, String> {
        let preimage = header.pow_preimage();
        let digest = self
            .vm
            .calculate_hash(&preimage)
            .map_err(|e| format!("RandomX hash failed: {e}"))?;
        if digest.len() < 32 {
            return Err("RandomX returned truncated digest".into());
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&digest[..32]);
        Ok(Hash(arr))
    }

    pub fn hash_header(&self, header: &BlockHeader) -> Hash {
        self.try_hash_header(header).unwrap_or(Hash([0xFF; 32]))
    }
}

/// Thread-safe upstream C++ RandomX PoW engine with true 2-epoch LRU caching,
/// lock-free hot reads, and pooled per-thread verification VMs.
pub struct RandomXEngine {
    mode: PowMode,
    max_cached_epochs: usize,
    use_clock: AtomicU64,
    /// Serializes cold epoch builds without blocking concurrent hot-epoch readers.
    build_lock: Mutex<()>,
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
            use_clock: AtomicU64::new(1),
            build_lock: Mutex::new(()),
            epochs: RwLock::new(Vec::with_capacity(max_cached_epochs)),
        }
    }

    fn next_tick(&self) -> u64 {
        self.use_clock.fetch_add(1, Ordering::Relaxed)
    }

    /// Retrieve or initialize the `EpochState` for `seed_key` using true LRU eviction.
    /// Cold ~256 MiB cache builds run outside the global `epochs` write lock so active-epoch
    /// readers never stall!
    fn try_get_or_init_epoch(&self, seed_key: Hash) -> Result<Arc<EpochState>, String> {
        // 1. Lock-free fast path (updates atomic LRU timestamp on hit)
        {
            let guard = self.epochs.read().unwrap_or_else(|e| e.into_inner());
            if let Some(ep) = guard.iter().find(|e| e.seed_key == seed_key) {
                ep.last_used.store(self.next_tick(), Ordering::Relaxed);
                return Ok(Arc::clone(ep));
            }
        }

        // 2. Serialize cold builds under `build_lock` while keeping `epochs` readable
        let _build_guard = self.build_lock.lock().unwrap_or_else(|e| e.into_inner());
        {
            let guard = self.epochs.read().unwrap_or_else(|e| e.into_inner());
            if let Some(ep) = guard.iter().find(|e| e.seed_key == seed_key) {
                ep.last_used.store(self.next_tick(), Ordering::Relaxed);
                return Ok(Arc::clone(ep));
            }
        }

        // In Fast mode (1-epoch budget), evict the previous 2.1 GiB dataset BEFORE allocating
        // the next one so peak RAM stays ~2.35 GiB instead of doubling to ~4.7 GiB at epoch switch.
        if self.max_cached_epochs == 1 {
            let mut guard = self.epochs.write().unwrap_or_else(|e| e.into_inner());
            guard.clear();
        }

        // Use recommended flags (JIT where supported) with real fallback to interpreted mode if
        // W^X kernel policy blocks JIT allocation.
        let mut flags = RandomXFlag::get_recommended_flags();
        if self.mode == PowMode::Fast {
            flags |= RandomXFlag::FLAG_FULL_MEM;
        }
        let cache = match RandomXCache::new(flags, seed_key.as_bytes()) {
            Ok(c) => c,
            Err(_) => {
                flags.remove(RandomXFlag::FLAG_JIT);
                RandomXCache::new(flags, seed_key.as_bytes())
                    .map_err(|e| format!("failed to allocate RandomX cache: {e}"))?
            }
        };

        let (cache_opt, dataset_opt) = match self.mode {
            PowMode::Light => (Some(cache), None),
            PowMode::Fast => {
                let dataset = RandomXDataset::new(flags, cache, 0)
                    .map_err(|e| format!("failed to allocate RandomX fast dataset: {e}"))?;
                (None, Some(dataset))
            }
        };

        let ep = Arc::new(EpochState {
            seed_key,
            flags,
            cache: cache_opt,
            dataset: dataset_opt,
            last_used: AtomicU64::new(self.next_tick()),
            vm_pool: Mutex::new(Vec::with_capacity(MAX_POOLED_VMS_PER_EPOCH)),
        });

        let mut guard = self.epochs.write().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= self.max_cached_epochs {
            if let Some((evict_idx, _)) = guard
                .iter()
                .enumerate()
                .min_by_key(|(_, e)| e.last_used.load(Ordering::Relaxed))
            {
                guard.remove(evict_idx);
            }
        }
        guard.push(Arc::clone(&ep));
        Ok(ep)
    }

    /// Ensure `seed_key` is warm in the LRU cache, returning an error if allocation fails (e.g. OOM).
    pub fn ensure_seed(&self, seed_key: Hash) -> Result<(), String> {
        self.try_get_or_init_epoch(seed_key).map(|_| ())
    }

    /// Spawn a dedicated thread-local `RandomXWorker` bound to `seed_key`'s cache/dataset.
    pub fn try_create_worker(&self, seed_key: Hash) -> Result<RandomXWorker, String> {
        let ep = self.try_get_or_init_epoch(seed_key)?;
        let vm = RandomXVM::new(ep.flags, ep.cache.clone(), ep.dataset.clone())
            .map_err(|e| format!("failed to initialize RandomX VM: {e}"))?;
        Ok(RandomXWorker {
            vm,
            _epoch_keepalive: ep,
        })
    }

    /// Spawn a dedicated thread-local `RandomXWorker` bound to `seed_key`'s cache/dataset.
    pub fn create_worker(&self, seed_key: Hash) -> RandomXWorker {
        self.try_create_worker(seed_key)
            .expect("failed to initialize RandomX worker")
    }

    /// Fallibly compute the 32-byte RandomX PoW hash using an epoch-owned bounded VM pool
    /// (zero TLS pinning of evicted epochs; surfaces OOM/VM errors instead of silent sentinel hash).
    pub fn try_hash_header(&self, header: &BlockHeader, seed_key: Hash) -> Result<Hash, String> {
        let ep = self.try_get_or_init_epoch(seed_key)?;
        let pooled = {
            let mut pool = ep.vm_pool.lock().unwrap_or_else(|e| e.into_inner());
            pool.pop()
        };
        let vm = match pooled {
            Some(v) => v,
            None => PooledVm(
                RandomXVM::new(ep.flags, ep.cache.clone(), ep.dataset.clone())
                    .map_err(|e| format!("failed to initialize RandomX VM: {e}"))?,
            ),
        };
        let preimage = header.pow_preimage();
        let res = vm
            .0
            .calculate_hash(&preimage)
            .map_err(|e| format!("RandomX hash failed: {e}"));
        {
            let mut pool = ep.vm_pool.lock().unwrap_or_else(|e| e.into_inner());
            if pool.len() < MAX_POOLED_VMS_PER_EPOCH {
                pool.push(vm);
            }
        }
        let digest = res?;
        if digest.len() < 32 {
            return Err("RandomX returned truncated digest".into());
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&digest[..32]);
        Ok(Hash(arr))
    }

    /// Fallibly check if `header` satisfies its own `target` under `seed_key`.
    pub fn try_verify_header(&self, header: &BlockHeader, seed_key: Hash) -> Result<bool, String> {
        let pow_hash = self.try_hash_header(header, seed_key)?;
        Ok(pow_hash.top_u128() <= header.target)
    }

    /// Compute the 32-byte RandomX PoW hash for a block header using the epoch-owned VM pool.
    pub fn hash_header(&self, header: &BlockHeader, seed_key: Hash) -> Hash {
        self.try_hash_header(header, seed_key)
            .unwrap_or(Hash([0xFF; 32]))
    }

    /// Check if `header` satisfies its own `target` under `seed_key`.
    pub fn verify_header(&self, header: &BlockHeader, seed_key: Hash) -> bool {
        self.try_verify_header(header, seed_key).unwrap_or(false)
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
