//! `skrvd` — Skerv (SKRV) full node daemon.

use axum::{
    extract::{DefaultBodyLimit, Query, Request, State},
    http::{header, StatusCode},
    middleware::{self, Next},
    response::Response,
    routing::{get, post},
    Json, Router,
};
use clap::{Parser, ValueEnum};
use serde::{Deserialize, Serialize};
use skerv_core::{
    block_subsidy, compute_next_target, compute_next_uniform_fee, default_data_dir_for_network,
    genesis_block, target_to_work, validate_timestamp, AsertAnchor, Block, BlockHeader, CoinbaseTx,
    FeeRingBuffer, Hash, Network, NodeMode, Transaction, ZkDigest, COINBASE_MATURITY,
    DEFAULT_MAX_REORG_DEPTH, DEFAULT_P2P_PORT, DEFAULT_RPC_PORT, EXACT_MAX_SUPPLY, FEE_FLOOR,
    MAINNET_SEED_NODES, MAX_BLOCK_SIZE, MAX_COINBASE_EXTRA_DATA, MAX_MEMPOOL_TXS,
    MAX_RPC_ARCHIVAL_RANGE, MAX_RPC_NULLIFIER_BATCH, MAX_STARK_PROOF_SIZE,
    MIN_OUTPUT_UNLOCK_OFFSET, MIN_TARGET, MTP_WINDOW, PROTOCOL_VERSION, PRUNED_RETAIN_BLOCKS,
    RPC_VERSION, TESTNET_P2P_PORT, TESTNET_RPC_PORT, TESTNET_SEED_NODES,
};
use skerv_crypto::{
    digest_to_zk, zk_note_commitment, zk_to_digest, MutatorSet, StarkProof, StarkVerifier,
    StealthAddress, TxPublicInputs, MLKEM1024_CT_LEN, NOTE_CIPHERTEXT_FIXED_LEN,
};
use skerv_net::{
    GossipAcceptance, GossipMessageId, Multiaddr, NetCommand, NetConfig, NetEvent, PeerId,
    SkervNetwork, SyncRequest, SyncResponse,
};
use skerv_pow::{derive_seed_height, derive_seed_key, PowMode, RandomXEngine};
use skerv_storage::{ArchivedStealthRecord, ChainStore, StateSnapshot};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use tokio::sync::mpsc;
use tracing::{error, info, warn};

const MAX_SYNC_HEADERS: u32 = 256;
const MAX_SYNC_BLOCKS_BATCH: usize = 32;
/// Hard byte budget for a single `SyncResponse::Blocks` batch (~4.5 MiB raw, always >= 1 block).
const MAX_SYNC_BLOCKS_BYTES: usize = 4_500_000;
/// Hard byte cap for mempool memory (64 MiB anti-OOM cap).
const MAX_MEMPOOL_BYTES: usize = 64 * 1024 * 1024;
/// Maximum archival output records returned per RPC page (anti-OOM cap).
const MAX_RPC_ARCHIVAL_RECORDS: usize = 2_000;
/// Hard JSON body cap for RPC (24 MiB — supports a full 4 MiB block in JSON ~15 MiB).
const MAX_RPC_BODY_BYTES: usize = 24 * 1024 * 1024;

#[derive(Clone, Copy, Debug, ValueEnum)]
enum CliNetwork {
    Mainnet,
    Testnet,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum CliMode {
    Pruned,
    Archival,
    Miner,
}

#[derive(Parser, Debug)]
#[command(name = "skrvd", version, about = "Skerv (SKRV) full node daemon")]
struct Args {
    /// Network to join (mainnet or testnet).
    #[arg(long, value_enum, default_value = "mainnet")]
    network: CliNetwork,

    /// Node storage mode (archival by default so local wallets can scan).
    #[arg(long, value_enum, default_value = "archival")]
    mode: CliMode,

    /// Data directory for chain.redb, node.key, .rpc_cookie, and peers.dat (default: ~/.skerv or %APPDATA%\skerv).
    #[arg(long)]
    data_dir: Option<PathBuf>,

    /// P2P listen port (default: 19471 mainnet, 29471 testnet).
    #[arg(long)]
    p2p_port: Option<u16>,

    /// Local RPC port on 127.0.0.1 (default: 19472 mainnet, 29472 testnet; ignored with --rpc-unix).
    #[arg(long)]
    rpc_port: Option<u16>,

    /// Unix socket path for local RPC (mode 0600, disables TCP RPC).
    #[arg(long)]
    rpc_unix: Option<PathBuf>,

    /// Static RPC bearer token (if omitted, creates a random 256-bit .rpc_cookie file).
    #[arg(long, env = "SKERV_RPC_TOKEN", hide_env_values = true)]
    rpc_token: Option<String>,

    /// Tor/I2P isolation mode (127.0.0.1 TCP only, refuses clearnet peers).
    #[arg(long, default_value_t = false)]
    tor: bool,

    /// SOCKS5 proxy address (e.g. 127.0.0.1:9050 for Tor).
    #[arg(long)]
    proxy: Option<String>,

    /// Maximum automatic reorganization depth (defaults to full retained snapshot window).
    #[arg(long, default_value_t = DEFAULT_MAX_REORG_DEPTH)]
    max_reorg_depth: u64,

    /// Bootstrap peer multiaddr (repeatable).
    #[arg(long)]
    bootstrap: Vec<String>,
}

#[derive(Debug)]
#[allow(dead_code)]
enum ApplyOutcome {
    AlreadyKnown(Hash),
    ExtendedTip(Hash),
    StoredSideBlock(Hash),
    Reorged {
        old_height: u64,
        new_height: u64,
        new_tip: Hash,
    },
    NeedSync,
}

struct ChainState {
    network: Network,
    store: ChainStore,
    pow: Arc<RandomXEngine>,
    tip_header: BlockHeader,
    /// Deterministic witness-independent block weight of the canonical tip (drives next uniform_fee).
    tip_block_weight: usize,
    mutator_set: MutatorSet,
    fee_ring: FeeRingBuffer,
    asert_anchor: AsertAnchor,
    max_reorg_depth: u64,
    mempool: HashMap<Hash, Transaction>,
    mempool_nullifiers: HashSet<ZkDigest>,
    mempool_bytes: usize,
    /// Separate Dandelion++ stempool (excluded from public Fluff rebroadcasts to prevent originator leaks).
    stempool: HashMap<Hash, Transaction>,
    stempool_nullifiers: HashSet<ZkDigest>,
    stempool_bytes: usize,
}

impl ChainState {
    fn open(
        network: Network,
        mode: NodeMode,
        data_dir: &PathBuf,
        max_reorg_depth: u64,
    ) -> anyhow::Result<Self> {
        std::fs::create_dir_all(data_dir)?;
        let db_path = data_dir.join("chain.redb");
        let store = ChainStore::open(&db_path, mode)?;
        let pow = Arc::new(RandomXEngine::new(PowMode::Light));

        // Clamp max_reorg_depth strictly to [1, PRUNED_RETAIN_BLOCKS] so reorg never crosses pruned nullifiers!
        let effective_max_reorg = if max_reorg_depth == 0 {
            PRUNED_RETAIN_BLOCKS
        } else {
            max_reorg_depth.min(PRUNED_RETAIN_BLOCKS)
        };

        let genesis = genesis_block(network);
        let genesis_hash = genesis.header.hash();
        let asert_anchor = AsertAnchor {
            height: 0,
            parent_timestamp: genesis.header.timestamp - skerv_core::TARGET_BLOCK_TIME_SECS,
            target: genesis.header.target,
        };

        let (tip_header, tip_block_weight, mutator_set, fee_ring) = match store.get_tip_height()? {
            None => {
                let ms = MutatorSet::new();
                let ring = FeeRingBuffer::new();
                let w = genesis.consensus_weight_bytes();
                store.put_block(&genesis, &[], &ms, &ring)?;
                (genesis.header, w, ms, ring)
            }
            Some(tip_h) => {
                // Strictly verify stored DB matches this network's Genesis block (prevent mainnet/testnet DB mixup!)
                let stored_gen = store.get_hash_by_height(0)?;
                if stored_gen != Some(genesis_hash) {
                    anyhow::bail!(
                        "database genesis mismatch for {network:?}: expected {genesis_hash}, found {stored_gen:?} (delete stale data_dir or switch --network)"
                    );
                }
                let hash = store
                    .get_hash_by_height(tip_h)?
                    .ok_or_else(|| anyhow::anyhow!("missing tip hash at height {tip_h}"))?;
                let hdr = store
                    .get_header(&hash)?
                    .ok_or_else(|| anyhow::anyhow!("missing tip header at height {tip_h}"))?;
                let w = store
                    .get_block(&hash)?
                    .map(|b| b.consensus_weight_bytes())
                    .unwrap_or(BlockHeader::PREIMAGE_LEN);
                let ms = store
                    .get_mutator_set()?
                    .ok_or_else(|| anyhow::anyhow!("corrupted DB: missing mutator_set metadata"))?;
                let ring = store
                    .get_fee_ring()?
                    .ok_or_else(|| anyhow::anyhow!("corrupted DB: missing fee_ring metadata"))?;
                (hdr, w, ms, ring)
            }
        };

        Ok(Self {
            network,
            store,
            pow,
            tip_header,
            tip_block_weight,
            mutator_set,
            fee_ring,
            asert_anchor,
            max_reorg_depth: effective_max_reorg,
            mempool: HashMap::new(),
            mempool_nullifiers: HashSet::new(),
            mempool_bytes: 0,
            stempool: HashMap::new(),
            stempool_nullifiers: HashSet::new(),
            stempool_bytes: 0,
        })
    }

    fn build_block_locator_from(&self, extra_tip: Option<Hash>) -> Vec<Hash> {
        let mut locator = Vec::new();
        if let Some(mut side_hash) = extra_tip {
            // Walk up to 8 recent headers from an active fork tip so forks > 135 blocks deep
            // always advance past the canonical locator without deadlocking.
            for _ in 0..8 {
                if !locator.contains(&side_hash) {
                    locator.push(side_hash);
                }
                let Ok(Some(hdr)) = self.store.get_header(&side_hash) else {
                    break;
                };
                if hdr.height == 0
                    || self.store.get_hash_by_height(hdr.height).ok().flatten() == Some(side_hash)
                {
                    break;
                }
                side_hash = hdr.prev_hash;
            }
        }
        let mut h = self.tip_header.height;
        let mut step = 1u64;
        let mut canon_added = 0usize;

        loop {
            if let Ok(Some(hash)) = self.store.get_hash_by_height(h) {
                if !locator.contains(&hash) {
                    locator.push(hash);
                }
                canon_added += 1;
            }
            if h == 0 {
                break;
            }
            if canon_added >= 10 {
                step = step.saturating_mul(2);
            }
            h = h.saturating_sub(step);
        }
        locator
    }

    fn headers_after_locator(&self, locator: &[Hash], max_headers: u32) -> Vec<BlockHeader> {
        let mut start_height = 1u64;
        // Cap locator scan to 64 hashes (anti-DoS against bogus locator floods)
        for hash in locator.iter().take(64) {
            if let Ok(Some(hdr)) = self.store.get_header(hash) {
                if self.store.get_hash_by_height(hdr.height).ok().flatten() == Some(*hash) {
                    start_height = hdr.height.saturating_add(1);
                    break;
                }
            }
        }

        let limit = (max_headers as usize).min(MAX_SYNC_HEADERS as usize);
        let mut out = Vec::with_capacity(limit);
        let mut h = start_height;
        while out.len() < limit && h <= self.tip_header.height {
            if let Ok(Some(hash)) = self.store.get_hash_by_height(h) {
                if let Ok(Some(hdr)) = self.store.get_header(&hash) {
                    out.push(hdr);
                }
            }
            h += 1;
        }
        out
    }

    fn recent_timestamps_at(&self, end_height: u64, count: usize) -> Vec<i64> {
        let mut ts = Vec::new();
        let start = end_height.saturating_sub((count as u64).saturating_sub(1));
        for h in start..=end_height {
            if let Ok(Some(hash)) = self.store.get_hash_by_height(h) {
                if let Ok(Some(hdr)) = self.store.get_header(&hash) {
                    ts.push(hdr.timestamp);
                }
            }
        }
        ts
    }

    /// Resolve the RandomX epoch seed key for `height` on the canonical chain.
    fn seed_key_for_height(&self, height: u64) -> Hash {
        self.seed_key_for_branch(height, &[])
    }

    /// Resolve the RandomX epoch seed key for a block whose parent is `parent_hash`,
    /// walking stored side-chain ancestors if needed so cross-epoch competing forks validate cleanly.
    fn seed_key_for_parent(&self, parent_hash: &Hash, height: u64) -> Hash {
        let seed_h = derive_seed_height(height);
        let mut cur_hash = *parent_hash;
        while let Ok(Some(hdr)) = self.store.get_header(&cur_hash) {
            if hdr.height == seed_h {
                return derive_seed_key(self.network, &cur_hash);
            }
            if hdr.height < seed_h || hdr.height == 0 {
                break;
            }
            // Fast jump once we hit the canonical chain
            if self.store.get_hash_by_height(hdr.height).ok().flatten() == Some(cur_hash) {
                break;
            }
            cur_hash = hdr.prev_hash;
        }
        self.seed_key_for_height(height)
    }

    /// Resolve the RandomX epoch seed key for `height` on a competing fork branch.
    fn seed_key_for_branch(&self, height: u64, branch_blocks: &[Block]) -> Hash {
        let seed_h = derive_seed_height(height);
        if let Some(blk) = branch_blocks.iter().find(|b| b.header.height == seed_h) {
            return derive_seed_key(self.network, &blk.header.hash());
        }
        let seed_hash = self
            .store
            .get_hash_by_height(seed_h)
            .ok()
            .flatten()
            .unwrap_or_else(|| genesis_block(self.network).header.hash());
        derive_seed_key(self.network, &seed_hash)
    }

    /// Collect up to `count` recent timestamps walking back from an arbitrary header hash
    /// (works for both canonical and side-chain branches).
    fn recent_timestamps_from_hash(&self, start_hash: &Hash, count: usize) -> Vec<i64> {
        let mut ts_rev = Vec::with_capacity(count);
        let mut cur = *start_hash;
        for _ in 0..count {
            let Ok(Some(hdr)) = self.store.get_header(&cur) else {
                break;
            };
            ts_rev.push(hdr.timestamp);
            if hdr.height == 0 {
                break;
            }
            cur = hdr.prev_hash;
        }
        ts_rev.reverse();
        ts_rev
    }

    fn next_uniform_fee(&self) -> u64 {
        compute_next_uniform_fee(self.tip_header.uniform_fee, self.tip_block_weight)
    }

    /// Admissible mempool fee band: allows one 12.5% tick downward tolerance and 2x upward headroom.
    fn mempool_fee_bounds(&self) -> (u64, u64) {
        let req = self.next_uniform_fee();
        let min_fee = (req.saturating_mul(7) / 8).max(FEE_FLOOR);
        let max_fee = req.saturating_mul(2).max(FEE_FLOOR.saturating_mul(2));
        (min_fee, max_fee)
    }

    fn eligible_mempool_count(&self) -> usize {
        let req_fee = self.next_uniform_fee();
        let max_fee = req_fee.saturating_mul(2);
        self.mempool
            .values()
            .chain(self.stempool.values())
            .filter(|tx| tx.fee >= req_fee && tx.fee <= max_fee)
            .count()
    }

    fn rebuild_mempool_index(&mut self) {
        self.mempool_nullifiers.clear();
        self.mempool_bytes = 0;
        for tx in self.mempool.values() {
            self.mempool_bytes = self.mempool_bytes.saturating_add(tx.serialized_size());
            for inp in &tx.inputs {
                self.mempool_nullifiers
                    .insert(inp.removal_record.nullifier_commitment);
            }
        }
        self.stempool_nullifiers.clear();
        self.stempool_bytes = 0;
        for tx in self.stempool.values() {
            self.stempool_bytes = self.stempool_bytes.saturating_add(tx.serialized_size());
            for inp in &tx.inputs {
                self.stempool_nullifiers
                    .insert(inp.removal_record.nullifier_commitment);
            }
        }
    }

    /// Evict mempool and stempool transactions whose anchor expired or whose nullifiers were spent.
    fn prune_mempool(&mut self) {
        let retain_fn = |tx: &Transaction, ms: &MutatorSet, store: &ChainStore| -> bool {
            if !ms
                .anchor_window
                .contains(tx.anchor_height, &tx.anchor_root)
            {
                return false;
            }
            for inp in &tx.inputs {
                if store
                    .is_nullifier_spent(&inp.removal_record.nullifier_commitment)
                    .unwrap_or(true)
                {
                    return false;
                }
            }
            true
        };
        let ms = &self.mutator_set;
        let store = &self.store;
        self.mempool.retain(|_, tx| retain_fn(tx, ms, store));
        self.stempool.retain(|_, tx| retain_fn(tx, ms, store));
        self.rebuild_mempool_index();
    }

    /// Fast pre-STARK stateful check run BEFORE burning CPU on Triton VM verification.
    /// Returns:
    /// - `Ok(Some(true))`: already validated in `stempool` (ready to promote on Fluff without re-verifying STARK)
    /// - `Ok(Some(false))`: already in `mempool` (duplicate -> Ignore)
    /// - `Ok(None)`: new candidate, proceed to off-lock STARK verification
    /// - `Err((reason, should_penalize))`: reject/ignore immediately without STARK verification.
    fn cheap_tx_precheck(&self, tx: &Transaction, is_stem: bool) -> Result<Option<bool>, (String, bool)> {
        if tx.version != 1 {
            return Err((format!("unsupported tx version {}", tx.version), true));
        }
        if tx.stark_proof.is_empty() || tx.stark_proof.len() > MAX_STARK_PROOF_SIZE {
            return Err(("invalid or oversized STARK proof".into(), true));
        }
        let txid = tx.txid();
        if self.mempool.contains_key(&txid) {
            return Ok(Some(false));
        }
        if let Some(existing) = self.stempool.get(&txid) {
            if existing.witness_hash() == tx.witness_hash() {
                return Ok(Some(true));
            }
            // Same txid with a different witness: fall through so corrupted proofs are
            // rejected and penalized rather than promoting unverified witness bytes.
        }
        let (min_fee, max_fee) = self.mempool_fee_bounds();
        if tx.fee < min_fee || tx.fee > max_fee {
            let penalize = tx.fee < FEE_FLOOR;
            return Err((
                format!("tx fee {} outside admissible mempool band [{min_fee}, {max_fee}]", tx.fee),
                penalize,
            ));
        }
        for inp in &tx.inputs {
            if let Err(e) = self.mutator_set.verify_removal_with_anchor(
                tx.anchor_height,
                &tx.anchor_root,
                &inp.removal_record,
                |nf| {
                    self.mempool_nullifiers.contains(nf)
                        || (is_stem && self.stempool_nullifiers.contains(nf))
                        || self.store.is_nullifier_spent(nf).unwrap_or(true)
                },
            ) {
                let msg = format!("mutator set check failed: {e}");
                let is_benign = msg.contains("double-spend")
                    || msg.contains("outside the anchor window")
                    || msg.contains("anchor root");
                return Err((msg, !is_benign));
            }
        }
        Ok(None)
    }

    /// Stateless cryptographic transaction validation (safe to run off-lock on `spawn_blocking`).
    fn preverify_tx_crypto(tx: &Transaction) -> Result<(), String> {
        if tx.version != 1 {
            return Err(format!("unsupported tx version {}", tx.version));
        }
        if tx.fee < FEE_FLOOR {
            return Err(format!(
                "tx fee {} below mandatory fee floor {}",
                tx.fee, FEE_FLOOR
            ));
        }
        if tx.stark_proof.is_empty() || tx.stark_proof.len() > MAX_STARK_PROOF_SIZE {
            return Err("invalid or oversized STARK proof".into());
        }
        if tx.outputs[0].commitment == tx.outputs[1].commitment {
            return Err("duplicate output commitments in transaction".into());
        }
        for (i, out) in tx.outputs.iter().enumerate() {
            if out.kem_ciphertext.len() != MLKEM1024_CT_LEN {
                return Err(format!(
                    "output {i} has invalid ML-KEM-1024 ciphertext length {}",
                    out.kem_ciphertext.len()
                ));
            }
            if out.encrypted_note.len() != NOTE_CIPHERTEXT_FIXED_LEN {
                return Err(format!(
                    "output {i} has non-standard encrypted note length {}",
                    out.encrypted_note.len()
                ));
            }
        }
        if tx.inputs[0].removal_record.nullifier_commitment
            == tx.inputs[1].removal_record.nullifier_commitment
        {
            return Err("in-transaction duplicate input nullifier".into());
        }

        let proof = StarkProof::from_bytes(&tx.stark_proof)
            .map_err(|e| format!("invalid stark proof bytes: {e}"))?;
        let pub_inputs = TxPublicInputs {
            anchor_root: tx.anchor_root,
            anchor_height: tx.anchor_height,
            nullifier_commitments: [
                tx.inputs[0].removal_record.nullifier_commitment,
                tx.inputs[1].removal_record.nullifier_commitment,
            ],
            output_commitments: [tx.outputs[0].commitment, tx.outputs[1].commitment],
            outputs_payload_hash: tx.outputs_payload_hash(),
            fee: tx.fee,
        };
        StarkVerifier::verify(&pub_inputs, &proof)
            .map_err(|e| format!("stark verification failed: {e}"))?;

        Ok(())
    }

    /// Full transaction validation (shape, fee band, anchor window, nullifiers, and optional STARK proof).
    fn validate_tx_against<F>(
        mutator_set: &MutatorSet,
        tx: &Transaction,
        expected_fee: Option<u64>,
        preverified_crypto: bool,
        is_spent: F,
    ) -> Result<(), String>
    where
        F: Fn(&ZkDigest) -> bool,
    {
        if let Some(req_fee) = expected_fee {
            let max_fee = req_fee.saturating_mul(2);
            if tx.fee < req_fee || tx.fee > max_fee {
                return Err(format!(
                    "fee out of consensus band: tx pays {}, block requires [{req_fee}, {max_fee}]",
                    tx.fee
                ));
            }
        }
        for inp in &tx.inputs {
            mutator_set
                .verify_removal_with_anchor(
                    tx.anchor_height,
                    &tx.anchor_root,
                    &inp.removal_record,
                    &is_spent,
                )
                .map_err(|e| format!("mutator set check failed: {e}"))?;
        }
        if !preverified_crypto {
            Self::preverify_tx_crypto(tx)?;
        }
        Ok(())
    }

    /// Stateful mempool insertion (or promotion from `stempool` -> `mempool` on Fluff) for a tx
    /// that already passed `preverify_tx_crypto`.
    /// Returns `Ok((txid, true))` if newly admitted/promoted to `mempool`, `Ok((txid, false))` if already in `mempool`.
    fn add_to_mempool_preverified(&mut self, tx: Transaction) -> Result<(Hash, bool), (String, bool)> {
        let txid = tx.txid();
        if self.mempool.contains_key(&txid) {
            return Ok((txid, false));
        }

        // If promoted from stempool, remove stempool entry first so its own nullifiers don't self-conflict.
        let was_in_stem = self.stempool.remove(&txid).is_some();
        if was_in_stem {
            self.rebuild_mempool_index();
        }

        let (min_fee, max_fee) = self.mempool_fee_bounds();
        if tx.fee < min_fee || tx.fee > max_fee {
            let penalize = tx.fee < FEE_FLOOR;
            return Err((
                format!("tx fee {} outside admissible mempool band [{min_fee}, {max_fee}]", tx.fee),
                penalize,
            ));
        }

        for inp in &tx.inputs {
            if let Err(e) = self.mutator_set.verify_removal_with_anchor(
                tx.anchor_height,
                &tx.anchor_root,
                &inp.removal_record,
                |nf| {
                    self.mempool_nullifiers.contains(nf)
                        || self.store.is_nullifier_spent(nf).unwrap_or(true)
                },
            ) {
                let msg = format!("mutator set check failed: {e}");
                let is_benign = msg.contains("double-spend")
                    || msg.contains("outside the anchor window")
                    || msg.contains("anchor root");
                return Err((msg, !is_benign));
            }
        }

        let tx_bytes = tx.serialized_size();
        if self.mempool.len() >= MAX_MEMPOOL_TXS
            || self.mempool_bytes.saturating_add(tx_bytes) > MAX_MEMPOOL_BYTES
        {
            self.prune_mempool();
            if self.mempool.len() >= MAX_MEMPOOL_TXS
                || self.mempool_bytes.saturating_add(tx_bytes) > MAX_MEMPOOL_BYTES
            {
                let next_fee = self.next_uniform_fee();
                let max_next = next_fee.saturating_mul(2);
                self.mempool
                    .retain(|_, existing| existing.fee >= next_fee && existing.fee <= max_next);
                self.rebuild_mempool_index();
            }
            if self.mempool.len() >= MAX_MEMPOOL_TXS
                || self.mempool_bytes.saturating_add(tx_bytes) > MAX_MEMPOOL_BYTES
            {
                return Err(("mempool is full".into(), false));
            }
        }

        for inp in &tx.inputs {
            self.mempool_nullifiers
                .insert(inp.removal_record.nullifier_commitment);
        }
        self.mempool_bytes = self.mempool_bytes.saturating_add(tx_bytes);
        self.mempool.insert(txid, tx);
        Ok((txid, true))
    }

    /// Insert a locally submitted or incoming Dandelion++ Stem transaction into the private
    /// `stempool` (never exposed to 60s Fluff rebroadcasts until Fluff arrival or embargo expiry).
    /// Returns `Ok((txid, true))` if newly inserted into `stempool`, `Ok((txid, false))` if already known.
    fn add_to_stempool_preverified(&mut self, tx: Transaction) -> Result<(Hash, bool), (String, bool)> {
        let txid = tx.txid();
        if self.mempool.contains_key(&txid) || self.stempool.contains_key(&txid) {
            return Ok((txid, false));
        }
        let (min_fee, max_fee) = self.mempool_fee_bounds();
        if tx.fee < min_fee || tx.fee > max_fee {
            let penalize = tx.fee < FEE_FLOOR;
            return Err((
                format!("tx fee {} outside admissible mempool band [{min_fee}, {max_fee}]", tx.fee),
                penalize,
            ));
        }
        for inp in &tx.inputs {
            if let Err(e) = self.mutator_set.verify_removal_with_anchor(
                tx.anchor_height,
                &tx.anchor_root,
                &inp.removal_record,
                |nf| {
                    self.mempool_nullifiers.contains(nf)
                        || self.stempool_nullifiers.contains(nf)
                        || self.store.is_nullifier_spent(nf).unwrap_or(true)
                },
            ) {
                let msg = format!("mutator set check failed: {e}");
                let is_benign = msg.contains("double-spend")
                    || msg.contains("outside the anchor window")
                    || msg.contains("anchor root");
                return Err((msg, !is_benign));
            }
        }

        let tx_bytes = tx.serialized_size();
        let max_stem_txs = MAX_MEMPOOL_TXS / 2;
        let max_stem_bytes = MAX_MEMPOOL_BYTES / 2;
        if self.stempool.len() >= max_stem_txs
            || self.stempool_bytes.saturating_add(tx_bytes) > max_stem_bytes
        {
            self.prune_mempool();
            if self.stempool.len() >= max_stem_txs
                || self.stempool_bytes.saturating_add(tx_bytes) > max_stem_bytes
            {
                return Err(("stempool is full".into(), false));
            }
        }
        for inp in &tx.inputs {
            self.stempool_nullifiers
                .insert(inp.removal_record.nullifier_commitment);
        }
        self.stempool_bytes = self.stempool_bytes.saturating_add(tx_bytes);
        self.stempool.insert(txid, tx);
        Ok((txid, true))
    }

    fn eligible_mempool_txs(&self, limit: usize) -> Vec<Transaction> {
        let req_fee = self.next_uniform_fee();
        let max_fee = req_fee.saturating_mul(2);
        let mut eligible: Vec<(&Hash, &Transaction)> = self
            .mempool
            .iter()
            .filter(|(_, tx)| tx.fee >= req_fee && tx.fee <= max_fee)
            .collect();
        // Rotate by tip hash so rebroadcast does not starve transactions in HashMap iteration order.
        let tip_h = self.tip_header.hash();
        eligible.sort_by_key(|(txid, _)| {
            let mut k = [0u8; 8];
            for i in 0..8 {
                k[i] = txid.0[i] ^ tip_h.0[i];
            }
            u64::from_le_bytes(k)
        });
        eligible.into_iter().take(limit).map(|(_, tx)| tx.clone()).collect()
    }

    fn build_block_template(&self, miner_address: &str) -> Result<(Block, Hash), String> {
        let addr = StealthAddress::decode_for_network(miner_address, self.network.is_testnet())
            .map_err(|e| format!("invalid miner stealth address for {}: {e}", self.network.as_str()))?;
        let next_height = self
            .tip_header
            .height
            .checked_add(1)
            .ok_or_else(|| "block height overflow".to_string())?;
        let now = unix_now();
        let mtp = skerv_core::median_time_past(
            &self.recent_timestamps_at(self.tip_header.height, MTP_WINDOW),
        );
        let timestamp = now.max(mtp + 1);

        let next_target = compute_next_target(
            &self.asert_anchor,
            self.tip_header.height,
            self.tip_header.timestamp,
            self.network.max_target(),
        );
        let uniform_fee = self.next_uniform_fee();

        let mut selected_txs = Vec::new();
        let mut running_size = 4_096usize; // Conservative headroom for ML-KEM-1024 coinbase
        let mut temp_ms = self.mutator_set.clone();
        let mut block_spent_nfs: HashSet<ZkDigest> = HashSet::new();

        let max_fee = uniform_fee.saturating_mul(2);
        for tx in self.mempool.values().chain(self.stempool.values()) {
            if tx.fee < uniform_fee || tx.fee > max_fee {
                continue;
            }
            let sz = tx.serialized_size();
            if running_size + sz > MAX_BLOCK_SIZE {
                continue;
            }
            if !self
                .mutator_set
                .anchor_window
                .contains(tx.anchor_height, &tx.anchor_root)
            {
                continue;
            }
            // Txs in mempool/stempool already passed STARK verification on admission; check nullifiers only!
            let mut conflict = false;
            for inp in &tx.inputs {
                let nf = &inp.removal_record.nullifier_commitment;
                if block_spent_nfs.contains(nf) || self.store.is_nullifier_spent(nf).unwrap_or(true)
                {
                    conflict = true;
                    break;
                }
            }
            if conflict {
                continue;
            }
            let mut tx_ok = true;
            let snap = temp_ms.clone();
            for inp in &tx.inputs {
                if temp_ms.apply_removal(&inp.removal_record).is_err() {
                    tx_ok = false;
                    break;
                }
            }
            if tx_ok {
                for out in &tx.outputs {
                    if temp_ms.try_add_commitment(out.commitment).is_err() {
                        tx_ok = false;
                        break;
                    }
                }
            }
            if !tx_ok {
                temp_ms = snap;
                continue;
            }
            for inp in &tx.inputs {
                block_spent_nfs.insert(inp.removal_record.nullifier_commitment);
            }
            running_size += sz;
            selected_txs.push(tx.clone());
        }

        let subsidy = block_subsidy(next_height);
        let mature_fee_payout = self.fee_ring.next_block_payout();
        let total_reward = subsidy.saturating_add(mature_fee_payout);

        let (cb_output_opt, cb_owner_pk, cb_randomness) = if total_reward > 0 {
            let unlock_h = next_height
                .checked_add(COINBASE_MATURITY)
                .ok_or_else(|| "coinbase unlock height overflow".to_string())?;
            let (cb_out, cb_note, cb_pk) = addr
                .create_stealth_output(total_reward, unlock_h)
                .map_err(|e| format!("failed to build coinbase stealth output: {e}"))?;
            temp_ms
                .try_add_commitment(cb_out.commitment)
                .map_err(|e| format!("commitment tree full: {e}"))?;
            (Some(cb_out), cb_pk, cb_note.randomness)
        } else {
            (None, ZkDigest::ZERO, ZkDigest::ZERO)
        };

        let mut extra_data = b"SKRV".to_vec();
        let mut extra_nonce = [0u8; 8];
        let _ = getrandom::fill(&mut extra_nonce);
        extra_data.extend_from_slice(&extra_nonce);

        let mutator_set_root = temp_ms.root();
        let coinbase = CoinbaseTx {
            height: next_height,
            reward: total_reward,
            output: cb_output_opt,
            owner_pk: cb_owner_pk,
            randomness: cb_randomness,
            extra_data,
        };

        let tx_merkle_root = Block::compute_tx_merkle_root(&coinbase, &selected_txs);
        let witness_merkle_root = Block::compute_witness_merkle_root(&selected_txs);
        let cumulative_work = self
            .tip_header
            .cumulative_work
            .saturating_add_u128(target_to_work(next_target));

        let header = BlockHeader {
            version: 1,
            height: next_height,
            prev_hash: self.tip_header.hash(),
            timestamp,
            target: next_target,
            uniform_fee,
            tx_merkle_root,
            witness_merkle_root,
            mutator_set_root,
            cumulative_work,
            nonce: 0,
        };

        let seed_key = self.seed_key_for_height(next_height);
        Ok((
            Block {
                header,
                coinbase,
                transactions: selected_txs,
            },
            seed_key,
        ))
    }

    /// Cheap structural & header validation run BEFORE expensive RandomX PoW / STARK checks.
    /// Prevents zero-PoW CPU DoS where an attacker sets `target = u128::MAX` with 4 MiB of fake txs.
    fn cheap_block_precheck(&self, block: &Block) -> Result<Option<(Arc<RandomXEngine>, Hash)>, String> {
        let block_hash = block.header.hash();
        if self.store.get_block(&block_hash).ok().flatten().is_some() {
            return Ok(None); // Already known
        }
        let parent_blk = if block.header.prev_hash == self.tip_header.hash() {
            None // Extending canonical tip
        } else {
            let Some(p) = self.store.get_block(&block.header.prev_hash).ok().flatten() else {
                return Ok(None); // Missing parent -> handled via NeedSync in caller
            };
            Some(p)
        };
        let (parent_hdr, parent_weight, recent_ts) = match &parent_blk {
            None => (
                &self.tip_header,
                self.tip_block_weight,
                self.recent_timestamps_at(self.tip_header.height, MTP_WINDOW),
            ),
            Some(pb) => (
                &pb.header,
                pb.consensus_weight_bytes(),
                self.recent_timestamps_from_hash(&block.header.prev_hash, MTP_WINDOW),
            ),
        };

        let h = block.header.height;
        if block.header.version != 1 {
            return Err(format!("unsupported header version {}", block.header.version));
        }
        if parent_hdr.height.checked_add(1) != Some(h) {
            return Err(format!("unexpected block height {h}"));
        }
        if block.serialized_size() > MAX_BLOCK_SIZE {
            return Err("block exceeds 4 MiB max size".into());
        }
        if block.coinbase.extra_data.len() > MAX_COINBASE_EXTRA_DATA {
            return Err("coinbase extra_data exceeds max length".into());
        }
        if parent_blk.is_some() {
            let min_fork_height = self.tip_header.height.saturating_sub(self.max_reorg_depth);
            if h <= min_fork_height {
                return Err(format!(
                    "side block at height {h} is below rolling finality window (min > {min_fork_height})"
                ));
            }
        }
        validate_timestamp(block.header.timestamp, &recent_ts, unix_now())
            .map_err(|e| format!("timestamp invalid: {e}"))?;
        let expected_target = compute_next_target(
            &self.asert_anchor,
            parent_hdr.height,
            parent_hdr.timestamp,
            self.network.max_target(),
        );
        if block.header.target != expected_target {
            return Err("ASERT target mismatch".into());
        }
        let expected_work = parent_hdr
            .cumulative_work
            .saturating_add_u128(target_to_work(expected_target));
        if block.header.cumulative_work != expected_work {
            return Err("cumulative_work mismatch".into());
        }
        let expected_fee = compute_next_uniform_fee(parent_hdr.uniform_fee, parent_weight);
        if block.header.uniform_fee != expected_fee {
            return Err("block uniform fee mismatch".into());
        }
        if block.header.tx_merkle_root
            != Block::compute_tx_merkle_root(&block.coinbase, &block.transactions)
        {
            return Err("tx_merkle_root mismatch".into());
        }
        if block.header.witness_merkle_root
            != Block::compute_witness_merkle_root(&block.transactions)
        {
            return Err("witness_merkle_root mismatch".into());
        }
        if block.coinbase.height != h {
            return Err("coinbase height mismatch".into());
        }
        let seed_key = self.seed_key_for_parent(&block.header.prev_hash, h);
        Ok(Some((Arc::clone(&self.pow), seed_key)))
    }

    #[allow(clippy::too_many_arguments)]
    fn validate_block_transition<F>(
        &self,
        block: &Block,
        parent_header: &BlockHeader,
        parent_block_weight: usize,
        recent_timestamps: &[i64],
        prev_ms: &MutatorSet,
        prev_ring: &FeeRingBuffer,
        seed_key: Hash,
        preverified_crypto: bool,
        base_is_spent: F,
    ) -> Result<(StateSnapshot, Vec<ArchivedStealthRecord>, Vec<ZkDigest>), String>
    where
        F: Fn(&ZkDigest) -> bool,
    {
        let h = block.header.height;
        if block.header.version != 1 {
            return Err(format!("unsupported header version {}", block.header.version));
        }
        if parent_header.height.checked_add(1) != Some(h) {
            return Err(format!(
                "unexpected block height {h}, expected {:?}",
                parent_header.height.checked_add(1)
            ));
        }
        if block.header.prev_hash != parent_header.hash() {
            return Err("prev_hash mismatch".into());
        }
        if block.serialized_size() > MAX_BLOCK_SIZE {
            return Err("block exceeds 4 MiB max size".into());
        }
        if block.coinbase.extra_data.len() > MAX_COINBASE_EXTRA_DATA {
            return Err("coinbase extra_data exceeds max length".into());
        }

        validate_timestamp(block.header.timestamp, recent_timestamps, unix_now())
            .map_err(|e| format!("timestamp invalid: {e}"))?;

        let expected_target = compute_next_target(
            &self.asert_anchor,
            parent_header.height,
            parent_header.timestamp,
            self.network.max_target(),
        );
        if block.header.target != expected_target {
            return Err(format!(
                "ASERT target mismatch: got {}, expected {}",
                block.header.target, expected_target
            ));
        }

        let expected_work = parent_header
            .cumulative_work
            .saturating_add_u128(target_to_work(expected_target));
        if block.header.cumulative_work != expected_work {
            return Err("cumulative_work mismatch".into());
        }

        if !preverified_crypto {
            let pow_ok = self
                .pow
                .try_verify_header(&block.header, seed_key)
                .map_err(|e| format!("RandomX verification error: {e}"))?;
            if !pow_ok {
                return Err("RandomX PoW hash does not meet target".into());
            }
        }

        let expected_fee = compute_next_uniform_fee(parent_header.uniform_fee, parent_block_weight);
        if block.header.uniform_fee != expected_fee {
            return Err(format!(
                "block uniform fee mismatch: got {}, expected {}",
                block.header.uniform_fee, expected_fee
            ));
        }

        let expected_merkle = Block::compute_tx_merkle_root(&block.coinbase, &block.transactions);
        if block.header.tx_merkle_root != expected_merkle {
            return Err("tx_merkle_root mismatch".into());
        }
        let expected_witness = Block::compute_witness_merkle_root(&block.transactions);
        if block.header.witness_merkle_root != expected_witness {
            return Err("witness_merkle_root mismatch".into());
        }

        let expected_reward = block_subsidy(h).saturating_add(prev_ring.next_block_payout());
        if block.coinbase.height != h || block.coinbase.reward != expected_reward {
            return Err(format!(
                "coinbase reward mismatch: got {}, expected {}",
                block.coinbase.reward, expected_reward
            ));
        }
        if expected_reward > 0 {
            let Some(ref cb_out) = block.coinbase.output else {
                return Err("missing coinbase stealth output".into());
            };
            if cb_out.kem_ciphertext.len() != MLKEM1024_CT_LEN
                || cb_out.encrypted_note.len() != NOTE_CIPHERTEXT_FIXED_LEN
            {
                return Err("invalid coinbase stealth output shape".into());
            }
            let owner_pk_d = zk_to_digest(&block.coinbase.owner_pk)
                .ok_or_else(|| "non-canonical coinbase owner_pk".to_string())?;
            let rand_d = zk_to_digest(&block.coinbase.randomness)
                .ok_or_else(|| "non-canonical coinbase randomness".to_string())?;
            let unlock_h = h
                .checked_add(COINBASE_MATURITY)
                .ok_or_else(|| "coinbase unlock height overflow".to_string())?;
            let expected_cb_commit = digest_to_zk(zk_note_commitment(
                expected_reward,
                unlock_h,
                owner_pk_d,
                rand_d,
            ));
            if cb_out.commitment != expected_cb_commit {
                return Err("coinbase commitment does not match consensus reward/maturity".into());
            }
        } else if block.coinbase.output.is_some() {
            return Err("zero-reward block must not contain a coinbase output".into());
        }

        let mut next_ms = prev_ms.clone();
        let mut archived = Vec::new();
        let mut new_nullifiers = Vec::new();
        let mut block_seen_nfs: HashSet<ZkDigest> = HashSet::new();
        let mut total_collected_fees = 0u64;

        for tx in &block.transactions {
            Self::validate_tx_against(prev_ms, tx, Some(expected_fee), preverified_crypto, |nf| {
                block_seen_nfs.contains(nf) || base_is_spent(nf)
            })?;
            for inp in &tx.inputs {
                let nf = inp.removal_record.nullifier_commitment;
                if !block_seen_nfs.insert(nf) {
                    return Err("double-spend within block".into());
                }
                next_ms
                    .apply_removal(&inp.removal_record)
                    .map_err(|e| format!("double-spend in block: {e}"))?;
                new_nullifiers.push(nf);
            }
            for out in &tx.outputs {
                let leaf_idx = next_ms
                    .try_add_commitment(out.commitment)
                    .map_err(|e| format!("commitment tree append failed: {e}"))?;
                archived.push(ArchivedStealthRecord {
                    block_height: h,
                    aocl_leaf_index: leaf_idx,
                    output: out.clone(),
                });
            }
            total_collected_fees = total_collected_fees.saturating_add(tx.fee);
        }

        if let Some(ref cb_out) = block.coinbase.output {
            let leaf_idx = next_ms
                .try_add_commitment(cb_out.commitment)
                .map_err(|e| format!("commitment tree append failed: {e}"))?;
            archived.push(ArchivedStealthRecord {
                block_height: h,
                aocl_leaf_index: leaf_idx,
                output: cb_out.clone(),
            });
        }

        let computed_root = next_ms.commit_block_root(h);
        if block.header.mutator_set_root != computed_root {
            return Err("mutator_set_root mismatch".into());
        }

        let mut next_ring = prev_ring.clone();
        let _paid = next_ring.advance(total_collected_fees);

        Ok((
            StateSnapshot {
                mutator_set: next_ms,
                fee_ring: next_ring,
            },
            archived,
            new_nullifiers,
        ))
    }

    fn ingest_block_inner(
        &mut self,
        block: Block,
        preverified_crypto: bool,
    ) -> Result<(ApplyOutcome, Vec<Hash>), String> {
        let block_hash = block.header.hash();

        if self.store.get_block(&block_hash).ok().flatten().is_some() {
            return Ok((ApplyOutcome::AlreadyKnown(block_hash), Vec::new()));
        }

        if block.header.prev_hash == self.tip_header.hash() {
            let parent_weight = self.tip_block_weight;
            let recent_ts = self.recent_timestamps_at(self.tip_header.height, MTP_WINDOW);
            let seed_key = self.seed_key_for_height(block.header.height);

            let (snap, archived, _) = self.validate_block_transition(
                &block,
                &self.tip_header,
                parent_weight,
                &recent_ts,
                &self.mutator_set,
                &self.fee_ring,
                seed_key,
                preverified_crypto,
                |nf| self.store.is_nullifier_spent(nf).unwrap_or(true),
            )?;

            let blk_weight = block.consensus_weight_bytes();
            self.store
                .put_block(&block, &archived, &snap.mutator_set, &snap.fee_ring)
                .map_err(|e| format!("storage write failed: {e}"))?;

            let confirmed_txids: Vec<Hash> = block.transactions.iter().map(|t| t.txid()).collect();
            for txid in &confirmed_txids {
                self.mempool.remove(txid);
                self.stempool.remove(txid);
            }

            let h = block.header.height;
            self.tip_header = block.header;
            self.tip_block_weight = blk_weight;
            self.mutator_set = snap.mutator_set;
            self.fee_ring = snap.fee_ring;
            self.prune_mempool();

            info!(
                height = h,
                hash = %block_hash,
                txs = confirmed_txids.len(),
                "Accepted block extending canonical tip"
            );
            return Ok((ApplyOutcome::ExtendedTip(block_hash), confirmed_txids));
        }

        let Some(parent_blk) = self
            .store
            .get_block(&block.header.prev_hash)
            .ok()
            .flatten()
        else {
            return Ok((ApplyOutcome::NeedSync, Vec::new()));
        };

        // Strict anti-disk-spam & consensus pre-validation BEFORE persisting any side block,
        // including coinbase opening, Merkle + witness roots, fee, timestamp, tx STARKs, and RandomX PoW.
        if block.header.version != 1 {
            return Err("side block unsupported header version".into());
        }
        if block.serialized_size() > MAX_BLOCK_SIZE {
            return Err("side block exceeds max size".into());
        }
        if block.coinbase.extra_data.len() > MAX_COINBASE_EXTRA_DATA {
            return Err("side block coinbase extra_data exceeds max length".into());
        }
        let h = block.header.height;
        if parent_blk.header.height.checked_add(1) != Some(h) {
            return Err("side block height mismatch".into());
        }
        let min_fork_height = self.tip_header.height.saturating_sub(self.max_reorg_depth);
        if h <= min_fork_height {
            return Err(format!(
                "side block at height {h} is below rolling finality window (min > {min_fork_height})"
            ));
        }
        let recent_ts = self.recent_timestamps_from_hash(&block.header.prev_hash, MTP_WINDOW);
        validate_timestamp(block.header.timestamp, &recent_ts, unix_now())
            .map_err(|e| format!("side block timestamp invalid: {e}"))?;
        let expected_target = compute_next_target(
            &self.asert_anchor,
            parent_blk.header.height,
            parent_blk.header.timestamp,
            self.network.max_target(),
        );
        if block.header.target != expected_target {
            return Err("side block ASERT target mismatch".into());
        }
        let expected_work = parent_blk
            .header
            .cumulative_work
            .saturating_add_u128(target_to_work(expected_target));
        if block.header.cumulative_work != expected_work {
            return Err("side block cumulative_work mismatch".into());
        }
        let expected_fee = compute_next_uniform_fee(
            parent_blk.header.uniform_fee,
            parent_blk.consensus_weight_bytes(),
        );
        if block.header.uniform_fee != expected_fee {
            return Err("side block uniform fee mismatch".into());
        }
        let expected_merkle = Block::compute_tx_merkle_root(&block.coinbase, &block.transactions);
        if block.header.tx_merkle_root != expected_merkle {
            return Err("side block tx_merkle_root mismatch".into());
        }
        let expected_witness = Block::compute_witness_merkle_root(&block.transactions);
        if block.header.witness_merkle_root != expected_witness {
            return Err("side block witness_merkle_root mismatch".into());
        }
        if block.coinbase.height != h {
            return Err("side block coinbase height mismatch".into());
        }
        let subsidy = block_subsidy(h);
        if let Ok(Some(parent_snap)) = self.store.get_state_snapshot(&parent_blk.header.hash()) {
            let expected_reward = subsidy.saturating_add(parent_snap.fee_ring.next_block_payout());
            if block.coinbase.reward != expected_reward {
                return Err(format!(
                    "side block coinbase reward mismatch: got {}, expected {}",
                    block.coinbase.reward, expected_reward
                ));
            }
        } else if block.coinbase.reward < subsidy || block.coinbase.reward > EXACT_MAX_SUPPLY {
            return Err("side block coinbase reward out of consensus bounds".into());
        }
        if block.coinbase.reward > 0 {
            let Some(ref cb_out) = block.coinbase.output else {
                return Err("side block missing coinbase stealth output".into());
            };
            if cb_out.kem_ciphertext.len() != MLKEM1024_CT_LEN
                || cb_out.encrypted_note.len() != NOTE_CIPHERTEXT_FIXED_LEN
            {
                return Err("side block invalid coinbase stealth output shape".into());
            }
            let owner_pk_d = zk_to_digest(&block.coinbase.owner_pk)
                .ok_or_else(|| "side block non-canonical coinbase owner_pk".to_string())?;
            let rand_d = zk_to_digest(&block.coinbase.randomness)
                .ok_or_else(|| "side block non-canonical coinbase randomness".to_string())?;
            let unlock_h = h
                .checked_add(COINBASE_MATURITY)
                .ok_or_else(|| "side block coinbase unlock overflow".to_string())?;
            let expected_cb_commit = digest_to_zk(zk_note_commitment(
                block.coinbase.reward,
                unlock_h,
                owner_pk_d,
                rand_d,
            ));
            if cb_out.commitment != expected_cb_commit {
                return Err("side block coinbase commitment mismatch".into());
            }
        } else if block.coinbase.output.is_some() {
            return Err("side block zero-reward block must not contain a coinbase output".into());
        }

        if !preverified_crypto {
            let seed_key = self.seed_key_for_parent(&block.header.prev_hash, h);
            let pow_ok = self
                .pow
                .try_verify_header(&block.header, seed_key)
                .map_err(|e| format!("side block RandomX verification error: {e}"))?;
            if !pow_ok {
                return Err("side block failed RandomX PoW check".into());
            }
            for tx in &block.transactions {
                Self::preverify_tx_crypto(tx)?;
            }
        }
        let max_tx_fee = expected_fee.saturating_mul(2);
        for tx in &block.transactions {
            if tx.fee < expected_fee || tx.fee > max_tx_fee {
                return Err("side block tx fee outside consensus band".into());
            }
        }

        if block.header.cumulative_work > self.tip_header.cumulative_work {
            return self.reorg_to_tip(block);
        }

        self.store
            .put_side_block(&block)
            .map_err(|e| format!("failed to store side block: {e}"))?;

        info!(
            height = block.header.height,
            hash = %block_hash,
            "Stored competing side-chain block (lower cumulative work)"
        );
        Ok((ApplyOutcome::StoredSideBlock(block_hash), Vec::new()))
    }

    fn reorg_to_tip(&mut self, new_tip_block: Block) -> Result<(ApplyOutcome, Vec<Hash>), String> {
        let mut branch_hashes_rev: Vec<Hash> = Vec::new();
        let mut cur_prev = new_tip_block.header.prev_hash;
        let common_ancestor_header: BlockHeader;
        let common_ancestor_weight: usize;

        loop {
            let Some(prev_hdr) = self
                .store
                .get_header(&cur_prev)
                .map_err(|e| format!("storage read error during reorg: {e}"))?
            else {
                return Ok((ApplyOutcome::NeedSync, Vec::new()));
            };
            let is_canonical = self
                .store
                .get_hash_by_height(prev_hdr.height)
                .ok()
                .flatten()
                == Some(cur_prev);
            if is_canonical {
                let reorg_depth = self.tip_header.height.saturating_sub(prev_hdr.height);
                if reorg_depth > self.max_reorg_depth {
                    return Err(format!(
                        "finality guard rejected deep reorg of {reorg_depth} blocks (max {})",
                        self.max_reorg_depth
                    ));
                }
                let Some(anc_blk) = self
                    .store
                    .get_block(&cur_prev)
                    .map_err(|e| format!("storage read error during reorg: {e}"))?
                else {
                    return Err("missing common ancestor full block for reorg".into());
                };
                common_ancestor_weight = anc_blk.consensus_weight_bytes();
                common_ancestor_header = prev_hdr;
                break;
            }
            if branch_hashes_rev.len() as u64 > self.max_reorg_depth.saturating_add(64) {
                return Err("side branch exceeds max reorg depth".into());
            }
            branch_hashes_rev.push(cur_prev);
            cur_prev = prev_hdr.prev_hash;
        }

        let reorg_depth = self
            .tip_header
            .height
            .saturating_sub(common_ancestor_header.height);

        let mut branch_blocks = Vec::with_capacity(branch_hashes_rev.len() + 1);
        for bh in branch_hashes_rev.into_iter().rev() {
            let Some(blk) = self
                .store
                .get_block(&bh)
                .map_err(|e| format!("storage read error during reorg: {e}"))?
            else {
                return Ok((ApplyOutcome::NeedSync, Vec::new()));
            };
            branch_blocks.push(blk);
        }
        branch_blocks.push(new_tip_block);

        let anc_hash = common_ancestor_header.hash();
        let anc_snap = self
            .store
            .get_state_snapshot(&anc_hash)
            .map_err(|e| format!("failed to read ancestor snapshot: {e}"))?
            .ok_or_else(|| {
                format!(
                    "reorg depth exceeds retained snapshot window (missing snapshot at height {})",
                    common_ancestor_header.height
                )
            })?;

        let mut rolling_ts =
            self.recent_timestamps_at(common_ancestor_header.height, MTP_WINDOW);
        let mut parent_hdr = common_ancestor_header.clone();
        let mut parent_w = common_ancestor_weight;
        let mut cur_ms = anc_snap.mutator_set;
        let mut cur_ring = anc_snap.fee_ring;

        let mut snapshots = Vec::with_capacity(branch_blocks.len());
        let mut archived_per_block = Vec::with_capacity(branch_blocks.len());
        let mut branch_spent_nfs: HashSet<ZkDigest> = HashSet::new();
        let anc_h = common_ancestor_header.height;

        for blk in &branch_blocks {
            let seed_key = self.seed_key_for_branch(blk.header.height, &branch_blocks);
            let (snap, archived, blk_nfs) = self.validate_block_transition(
                blk,
                &parent_hdr,
                parent_w,
                &rolling_ts,
                &cur_ms,
                &cur_ring,
                seed_key,
                false,
                |nf| {
                    branch_spent_nfs.contains(nf)
                        || self
                            .store
                            .is_nullifier_spent_at_or_before(nf, anc_h)
                            .unwrap_or(true)
                },
            )?;
            branch_spent_nfs.extend(blk_nfs);

            rolling_ts.push(blk.header.timestamp);
            if rolling_ts.len() > MTP_WINDOW {
                rolling_ts.remove(0);
            }
            parent_hdr = blk.header.clone();
            parent_w = blk.consensus_weight_bytes();
            cur_ms = snap.mutator_set.clone();
            cur_ring = snap.fee_ring.clone();

            snapshots.push(snap);
            archived_per_block.push(archived);
        }

        let old_tip_height = self.tip_header.height;
        let mut orphaned_txs = Vec::new();
        for h in (common_ancestor_header.height + 1)..=old_tip_height {
            if let Ok(Some(old_blk)) = self.store.get_block_by_height(h) {
                orphaned_txs.extend(old_blk.transactions);
            }
        }

        self.store
            .commit_reorg(
                common_ancestor_header.height,
                old_tip_height,
                &branch_blocks,
                &snapshots,
                &archived_per_block,
            )
            .map_err(|e| format!("atomic reorg commit failed: {e}"))?;

        let new_tip_blk = branch_blocks.last().unwrap();
        let new_tip_hdr = new_tip_blk.header.clone();
        let new_tip_weight = new_tip_blk.consensus_weight_bytes();
        let new_tip_hash = new_tip_hdr.hash();
        let new_height = new_tip_hdr.height;

        self.tip_header = new_tip_hdr;
        self.tip_block_weight = new_tip_weight;
        self.mutator_set = cur_ms;
        self.fee_ring = cur_ring;

        let mut confirmed_txids = Vec::new();
        for blk in &branch_blocks {
            for tx in &blk.transactions {
                let txid = tx.txid();
                self.mempool.remove(&txid);
                self.stempool.remove(&txid);
                confirmed_txids.push(txid);
            }
        }
        self.prune_mempool();
        for tx in orphaned_txs {
            let _ = self.add_to_mempool_preverified(tx);
        }

        if reorg_depth > 20 {
            warn!(
                ancestor_height = common_ancestor_header.height,
                reorg_depth,
                old_height = old_tip_height,
                new_height,
                new_tip = %new_tip_hash,
                "Deep chain reorganization committed"
            );
        } else {
            warn!(
                ancestor_height = common_ancestor_header.height,
                reorg_depth,
                old_height = old_tip_height,
                new_height,
                new_tip = %new_tip_hash,
                "Chain reorganization committed"
            );
        }

        Ok((
            ApplyOutcome::Reorged {
                old_height: old_tip_height,
                new_height,
                new_tip: new_tip_hash,
            },
            confirmed_txids,
        ))
    }
}

struct AppState {
    peer_id: PeerId,
    chain: RwLock<ChainState>,
    connected_peers: RwLock<Vec<PeerId>>,
    /// Per-peer newest validated header hash (including side-chain tips) to prevent deep-fork sync deadlocks.
    peer_sync_tips: RwLock<HashMap<PeerId, Hash>>,
    net_tx: mpsc::Sender<NetCommand>,
    rpc_token_hash: [u8; 32],
    allowed_hosts: Vec<String>,
    unix_socket_mode: bool,
}

impl AppState {
    fn read_chain(&self) -> RwLockReadGuard<'_, ChainState> {
        self.chain.read().unwrap_or_else(|e| e.into_inner())
    }

    fn write_chain(&self) -> RwLockWriteGuard<'_, ChainState> {
        self.chain.write().unwrap_or_else(|e| e.into_inner())
    }
}

/// Hardened RPC Auth + Anti-DNS-Rebinding + Anti-CSRF middleware.
async fn rpc_security_middleware(
    State(app): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Result<Response, (StatusCode, &'static str)> {
    // 1. Block all browser CSRF / DNS-rebinding requests carrying an Origin header
    if req.headers().contains_key(header::ORIGIN) {
        return Err((StatusCode::FORBIDDEN, "cross-origin browser requests forbidden"));
    }

    // 2. Enforce strict Host header validation on TCP loopback (anti-DNS-rebinding!)
    if !app.unix_socket_mode {
        let host = req
            .headers()
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !app.allowed_hosts.iter().any(|h| h == host) {
            return Err((StatusCode::FORBIDDEN, "forbidden Host header (DNS rebinding guard)"));
        }
    }

    // 3. Mandatory constant-time Bearer token authentication over fixed 32-byte BLAKE3 digests
    // (eliminates token-length timing leaks on custom --rpc-token values).
    let auth_header = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    let provided_hash = *Hash::blake3_domain(b"SKERV_RPC_TOKEN_V1", auth_header.as_bytes()).as_bytes();
    let authorized = bool::from(provided_hash.ct_eq(&app.rpc_token_hash));
    if !authorized {
        return Err((StatusCode::UNAUTHORIZED, "missing or invalid RPC bearer token"));
    }

    Ok(next.run(req).await)
}

#[derive(Serialize)]
struct StatusResponse {
    protocol_version: u32,
    rpc_version: u32,
    peer_id: String,
    network: String,
    mode: String,
    height: u64,
    tip_hash: String,
    cumulative_work: String,
    target: String,
    uniform_fee: u64,
    fee_floor: u64,
    min_output_unlock_offset: u64,
    mutator_set_root: String,
    aocl_root: String,
    mempool_size: usize,
    eligible_mempool_size: usize,
    fee_buffer_queued: u64,
}

#[derive(Deserialize)]
struct TemplateRequest {
    miner_address: String,
}

#[derive(Serialize)]
struct TemplateResponse {
    block: Block,
    seed_key_hex: String,
    eligible_mempool_size: usize,
}

#[derive(Deserialize)]
struct DialRequest {
    multiaddr: String,
}

#[derive(Deserialize)]
struct ArchivalQuery {
    from: Option<u64>,
    to: Option<u64>,
}

async fn rpc_status(State(app): State<Arc<AppState>>) -> Json<StatusResponse> {
    let chain = app.read_chain();
    Json(StatusResponse {
        protocol_version: PROTOCOL_VERSION,
        rpc_version: RPC_VERSION,
        peer_id: app.peer_id.to_string(),
        network: format!("{:?}", chain.network),
        mode: format!("{:?}", chain.store.mode()),
        height: chain.tip_header.height,
        tip_hash: chain.tip_header.hash().to_hex(),
        cumulative_work: chain.tip_header.cumulative_work.to_string(),
        target: format!("{:032x}", chain.tip_header.target),
        uniform_fee: chain.next_uniform_fee(),
        fee_floor: FEE_FLOOR,
        min_output_unlock_offset: MIN_OUTPUT_UNLOCK_OFFSET,
        mutator_set_root: chain.mutator_set.root().to_hex(),
        aocl_root: chain.mutator_set.aocl_root().to_hex(),
        mempool_size: chain.mempool.len(),
        eligible_mempool_size: chain.eligible_mempool_count(),
        fee_buffer_queued: chain.fee_ring.total_queued(),
    })
}

async fn rpc_get_block_template(
    State(app): State<Arc<AppState>>,
    Json(req): Json<TemplateRequest>,
) -> Result<Json<TemplateResponse>, (StatusCode, String)> {
    let chain = app.read_chain();
    let (block, seed_key) = chain
        .build_block_template(&req.miner_address)
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    let eligible_mempool_size = chain.eligible_mempool_count();
    Ok(Json(TemplateResponse {
        block,
        seed_key_hex: seed_key.to_hex(),
        eligible_mempool_size,
    }))
}

async fn rpc_submit_block(
    State(app): State<Arc<AppState>>,
    Json(block): Json<Block>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    // Cheap precheck + off-lock RandomX/STARK verification so local submit never stalls RPC.
    let pre = {
        let chain = app.read_chain();
        chain
            .cheap_block_precheck(&block)
            .map_err(|e| (StatusCode::BAD_REQUEST, e))?
    };
    let mut preverified = false;
    if let Some((pow, seed_key)) = pre {
        let hdr = block.header.clone();
        let txs = block.transactions.clone();
        tokio::task::spawn_blocking(move || {
            let ok = pow
                .try_verify_header(&hdr, seed_key)
                .map_err(|e| format!("RandomX verification error: {e}"))?;
            if !ok {
                return Err("RandomX PoW hash does not meet target".to_string());
            }
            for tx in &txs {
                ChainState::preverify_tx_crypto(tx)?;
            }
            Ok(())
        })
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("verify task failed: {e}")))?
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
        preverified = true;
    }

    let (outcome, confirmed_txids) = {
        let mut chain = app.write_chain();
        chain
            .ingest_block_inner(block.clone(), preverified)
            .map_err(|e| (StatusCode::BAD_REQUEST, e))?
    };
    let hash = block.header.hash();
    let accepted = matches!(
        outcome,
        ApplyOutcome::ExtendedTip(_) | ApplyOutcome::Reorged { .. }
    );
    if accepted {
        if !confirmed_txids.is_empty() {
            let _ = app
                .net_tx
                .send(NetCommand::PruneDandelionTxs(confirmed_txids))
                .await;
        }
        let _ = app.net_tx.send(NetCommand::BroadcastBlock(block)).await;
    }
    Ok(Json(serde_json::json!({
        "accepted": accepted,
        "hash": hash.to_hex(),
        "outcome": format!("{outcome:?}")
    })))
}

async fn rpc_submit_tx(
    State(app): State<Arc<AppState>>,
    Json(tx): Json<Transaction>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    // Cheap stateful precheck (including fee band & anchor window) before STARK verification.
    let pre = {
        let chain = app.read_chain();
        chain.cheap_tx_precheck(&tx, true)
    };
    match pre {
        Ok(Some(_)) => {
            return Ok(Json(serde_json::json!({
                "accepted": true,
                "txid": tx.txid().to_hex()
            })));
        }
        Err((e, _)) => return Err((StatusCode::BAD_REQUEST, e)),
        Ok(None) => {}
    }

    // Run heavy STARK verification off-lock so spam never stalls RPC or P2P.
    let tx_verify = tx.clone();
    tokio::task::spawn_blocking(move || ChainState::preverify_tx_crypto(&tx_verify))
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("verify task failed: {e}")))?
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;

    // Admit locally submitted tx into private `stempool` so 60s Fluff rebroadcasts cannot leak it early.
    let (txid, is_new) = {
        let mut chain = app.write_chain();
        chain
            .add_to_stempool_preverified(tx.clone())
            .map_err(|(e, _)| (StatusCode::BAD_REQUEST, e))?
    };
    if is_new {
        let _ = app.net_tx.send(NetCommand::SubmitLocalTx(tx)).await;
    }
    Ok(Json(serde_json::json!({ "accepted": true, "txid": txid.to_hex() })))
}

async fn rpc_dial(
    State(app): State<Arc<AppState>>,
    Json(req): Json<DialRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let addr: Multiaddr = req
        .multiaddr
        .parse()
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid multiaddr: {e}")))?;
    let _ = app.net_tx.try_send(NetCommand::Dial(addr));
    Ok(Json(serde_json::json!({ "dialing": req.multiaddr })))
}

#[derive(Deserialize)]
struct CheckNullifiersRequest {
    nullifiers: Vec<String>,
}

async fn rpc_check_nullifiers(
    State(app): State<Arc<AppState>>,
    Json(req): Json<CheckNullifiersRequest>,
) -> Result<Json<Vec<String>>, (StatusCode, String)> {
    if req.nullifiers.len() > MAX_RPC_NULLIFIER_BATCH {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("batch exceeds max {MAX_RPC_NULLIFIER_BATCH} nullifiers"),
        ));
    }
    let mut candidates = Vec::with_capacity(req.nullifiers.len());
    for s in &req.nullifiers {
        let nf = ZkDigest::from_hex(s)
            .map_err(|_| (StatusCode::BAD_REQUEST, format!("malformed nullifier hex: {s}")))?;
        candidates.push(nf);
    }
    let chain = app.read_chain();
    let mut spent = chain
        .store
        .filter_spent_nullifiers(&candidates)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    // Include pending mempool and local stempool nullifiers so back-to-back wallet sends never collide.
    let mut spent_set: HashSet<ZkDigest> = spent.iter().copied().collect();
    for nf in &candidates {
        if (chain.mempool_nullifiers.contains(nf) || chain.stempool_nullifiers.contains(nf))
            && spent_set.insert(*nf)
        {
            spent.push(*nf);
        }
    }
    Ok(Json(spent.into_iter().map(|h| h.to_hex()).collect()))
}

async fn rpc_archival_outputs(
    State(app): State<Arc<AppState>>,
    Query(q): Query<ArchivalQuery>,
) -> Result<([(header::HeaderName, String); 1], Json<Vec<ArchivedStealthRecord>>), (StatusCode, String)>
{
    let chain = app.read_chain();
    if chain.store.mode() != NodeMode::Archival {
        return Err((
            StatusCode::NOT_IMPLEMENTED,
            format!(
                "node is running in {:?} mode; archival wallet scanning requires --mode archival",
                chain.store.mode()
            ),
        ));
    }
    let tip_h = chain.tip_header.height;
    let from = q.from.unwrap_or(0);
    let to = q.to.unwrap_or(tip_h).min(tip_h);
    if to < from {
        return Ok((
            [(
                header::HeaderName::from_static("x-archival-last-height"),
                to.to_string(),
            )],
            Json(vec![]),
        ));
    }
    if to.saturating_sub(from) >= MAX_RPC_ARCHIVAL_RANGE {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("archival query span exceeds max {MAX_RPC_ARCHIVAL_RANGE} blocks per page"),
        ));
    }
    let (records, last_included_height) = chain
        .store
        .get_archival_outputs_capped(from, to, MAX_RPC_ARCHIVAL_RECORDS)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok((
        [(
            header::HeaderName::from_static("x-archival-last-height"),
            last_included_height.to_string(),
        )],
        Json(records),
    ))
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Write a fresh 256-bit `.rpc_cookie` atomically with strict `0600` permissions on Unix
/// (eliminates 0644 -> 0600 TOCTOU permission race!).
fn init_rpc_cookie(data_dir: &PathBuf, explicit_token: Option<String>) -> anyhow::Result<(String, PathBuf)> {
    let token = match explicit_token {
        Some(t) if t.len() >= 16 => t,
        Some(_) => anyhow::bail!("--rpc-token must be at least 16 characters"),
        None => {
            let mut raw = [0u8; 32];
            getrandom::fill(&mut raw)?;
            hex::encode(raw)
        }
    };
    let cookie_path = data_dir.join(".rpc_cookie");
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let tmp_path = data_dir.join(".rpc_cookie.tmp");
        let _ = std::fs::remove_file(&tmp_path);
        let mut f = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp_path)?;
        f.write_all(token.as_bytes())?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp_path, &cookie_path)?;
    }
    #[cfg(not(unix))]
    {
        use std::io::Write;
        let mut suffix = [0u8; 4];
        let _ = getrandom::fill(&mut suffix);
        let tmp_path = data_dir.join(format!(".rpc_cookie.tmp.{}", hex::encode(suffix)));
        let mut f = std::fs::File::create(&tmp_path)?;
        f.write_all(token.as_bytes())?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp_path, &cookie_path)?;
    }
    Ok((token, cookie_path))
}

async fn request_headers_from(app: &Arc<AppState>, peer: PeerId) {
    let extra_tip = app
        .peer_sync_tips
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .get(&peer)
        .copied();
    let (magic, locator) = {
        let chain = app.read_chain();
        (chain.network.magic(), chain.build_block_locator_from(extra_tip))
    };
    let _ = app.net_tx.try_send(NetCommand::SendSyncRequest {
        peer,
        request: SyncRequest::GetHeaders {
            magic,
            locator,
            max_headers: MAX_SYNC_HEADERS,
        },
    });
}

async fn penalize_peer(app: &Arc<AppState>, peer: PeerId, penalty: u32, reason: impl Into<String>) {
    let _ = app.net_tx.try_send(NetCommand::PenalizePeer {
        peer,
        penalty,
        reason: reason.into(),
    });
}

async fn report_gossip(
    app: &Arc<AppState>,
    peer: PeerId,
    message_id: GossipMessageId,
    acceptance: GossipAcceptance,
) {
    let _ = app.net_tx.try_send(NetCommand::ReportGossipValidation {
        peer,
        message_id,
        acceptance,
    });
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();
    let network = match args.network {
        CliNetwork::Mainnet => Network::Mainnet,
        CliNetwork::Testnet => Network::Testnet,
    };
    let mode = match args.mode {
        CliMode::Pruned => NodeMode::Pruned,
        CliMode::Archival => NodeMode::Archival,
        CliMode::Miner => NodeMode::Miner,
    };

    let p2p_port = args.p2p_port.unwrap_or(match network {
        Network::Mainnet => DEFAULT_P2P_PORT,
        Network::Testnet => TESTNET_P2P_PORT,
    });
    let rpc_port = args.rpc_port.unwrap_or(match network {
        Network::Mainnet => DEFAULT_RPC_PORT,
        Network::Testnet => TESTNET_RPC_PORT,
    });

    let data_dir = args
        .data_dir
        .unwrap_or_else(|| default_data_dir_for_network(network));
    let chain = ChainState::open(network, mode, &data_dir, args.max_reorg_depth)?;
    let (rpc_token, cookie_path) = init_rpc_cookie(&data_dir, args.rpc_token)?;
    let rpc_token_hash = *Hash::blake3_domain(b"SKERV_RPC_TOKEN_V1", rpc_token.as_bytes()).as_bytes();
    drop(rpc_token);
    info!(
        network = ?network,
        mode = ?mode,
        height = chain.tip_header.height,
        max_reorg_depth = chain.max_reorg_depth,
        tip = %chain.tip_header.hash(),
        cookie = %cookie_path.display(),
        "Node state loaded"
    );

    let default_seeds = match network {
        Network::Mainnet => MAINNET_SEED_NODES,
        Network::Testnet => TESTNET_SEED_NODES,
    };
    let mut bootstrap_peers: Vec<Multiaddr> = default_seeds
        .iter()
        .filter_map(|s| s.parse().ok())
        .collect();
    bootstrap_peers.extend(args.bootstrap.iter().filter_map(|s| s.parse().ok()));

    let net_cfg = NetConfig {
        network,
        listen_port: p2p_port,
        tor_only: args.tor,
        socks5_proxy: args.proxy,
        bootstrap_peers,
        peers_dat_path: data_dir.join("peers.dat"),
    };

    let (net_tx, net_rx) = mpsc::channel::<NetCommand>(4096);
    let (evt_tx, mut evt_rx) = mpsc::channel::<NetEvent>(512);

    let p2p = SkervNetwork::new(net_cfg).map_err(|e| anyhow::anyhow!("{e}"))?;
    let local_peer_id = p2p.local_peer_id();
    tokio::spawn(async move {
        p2p.run(net_rx, evt_tx).await;
    });

    let allowed_hosts = vec![
        format!("127.0.0.1:{rpc_port}"),
        format!("localhost:{rpc_port}"),
        format!("[::1]:{rpc_port}"),
    ];
    let unix_socket_mode = args.rpc_unix.is_some();

    let app_state = Arc::new(AppState {
        peer_id: local_peer_id,
        chain: RwLock::new(chain),
        connected_peers: RwLock::new(Vec::new()),
        peer_sync_tips: RwLock::new(HashMap::new()),
        net_tx,
        rpc_token_hash,
        allowed_hosts,
        unix_socket_mode,
    });

    // Periodic sync watchdog (every 20s) + mempool rebroadcast (every 60s)
    // so IBD never stalls on an unresponsive peer and unmined txs survive transient publish errors.
    let watchdog_state = Arc::clone(&app_state);
    tokio::spawn(async move {
        let mut sync_tick = tokio::time::interval(Duration::from_secs(20));
        let mut rebroadcast_tick = tokio::time::interval(Duration::from_secs(60));
        sync_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        rebroadcast_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut peer_cursor: usize = 0;
        loop {
            tokio::select! {
                _ = sync_tick.tick() => {
                    let target_peer = {
                        let peers = watchdog_state
                            .connected_peers
                            .read()
                            .unwrap_or_else(|e| e.into_inner());
                        if peers.is_empty() {
                            None
                        } else {
                            let idx = peer_cursor % peers.len();
                            peer_cursor = peer_cursor.wrapping_add(1);
                            Some(peers[idx])
                        }
                    };
                    if let Some(peer) = target_peer {
                        request_headers_from(&watchdog_state, peer).await;
                    }
                }
                _ = rebroadcast_tick.tick() => {
                    let has_peers = !watchdog_state
                        .connected_peers
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
                        .is_empty();
                    if has_peers {
                        let txs = {
                            let chain = watchdog_state.read_chain();
                            chain.eligible_mempool_txs(8)
                        };
                        for tx in txs {
                            let _ = watchdog_state.net_tx.try_send(NetCommand::BroadcastTxFluff(tx));
                        }
                    }
                }
            }
        }
    });

    let p2p_state = Arc::clone(&app_state);
    tokio::spawn(async move {
        while let Some(evt) = evt_rx.recv().await {
            match evt {
                NetEvent::PeerConnected(peer) => {
                    {
                        let mut peers = p2p_state
                            .connected_peers
                            .write()
                            .unwrap_or_else(|e| e.into_inner());
                        if !peers.contains(&peer) {
                            peers.push(peer);
                        }
                    }
                    info!("Peer connected: {peer} — requesting headers");
                    request_headers_from(&p2p_state, peer).await;
                }
                NetEvent::PeerDisconnected(peer) => {
                    {
                        let mut peers = p2p_state
                            .connected_peers
                            .write()
                            .unwrap_or_else(|e| e.into_inner());
                        peers.retain(|p| *p != peer);
                    }
                    p2p_state
                        .peer_sync_tips
                        .write()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&peer);
                    info!("Peer disconnected: {peer}");
                }
                NetEvent::BlockReceived {
                    peer,
                    message_id,
                    block,
                } => {
                    // Validate ALL cheap structural/header/target/merkle/witness invariants BEFORE
                    // burning any CPU on RandomX PoW or Triton VM STARK verification.
                    enum BlockPrecheck {
                        AlreadyKnown,
                        MissingParent,
                        Invalid(String),
                        Verify(Arc<RandomXEngine>, Hash),
                    }
                    let precheck = {
                        let chain = p2p_state.read_chain();
                        let bh = block.header.hash();
                        if chain.store.get_block(&bh).ok().flatten().is_some() {
                            BlockPrecheck::AlreadyKnown
                        } else if block.header.prev_hash != chain.tip_header.hash()
                            && chain.store.get_block(&block.header.prev_hash).ok().flatten().is_none()
                        {
                            BlockPrecheck::MissingParent
                        } else {
                            match chain.cheap_block_precheck(&block) {
                                Ok(Some((pow, seed_key))) => BlockPrecheck::Verify(pow, seed_key),
                                Ok(None) => BlockPrecheck::AlreadyKnown,
                                Err(e) => BlockPrecheck::Invalid(e),
                            }
                        }
                    };
                    match precheck {
                        BlockPrecheck::AlreadyKnown => {
                            report_gossip(&p2p_state, peer, message_id, GossipAcceptance::Ignore)
                                .await;
                            continue;
                        }
                        BlockPrecheck::MissingParent => {
                            report_gossip(&p2p_state, peer, message_id, GossipAcceptance::Ignore)
                                .await;
                            info!("Missing parent for P2P block from {peer}; requesting headers");
                            request_headers_from(&p2p_state, peer).await;
                            continue;
                        }
                        BlockPrecheck::Invalid(e) => {
                            report_gossip(&p2p_state, peer, message_id, GossipAcceptance::Reject)
                                .await;
                            warn!("Rejected P2P block from {peer} in cheap precheck: {e}");
                            penalize_peer(&p2p_state, peer, 50, format!("invalid block: {e}"))
                                .await;
                            continue;
                        }
                        BlockPrecheck::Verify(pow, seed_key) => {
                            let blk_hdr = block.header.clone();
                            let blk_txs = block.transactions.clone();
                            let crypto_ok = tokio::task::spawn_blocking(move || {
                                let pow_ok = pow
                                    .try_verify_header(&blk_hdr, seed_key)
                                    .map_err(|e| format!("RandomX error: {e}"))?;
                                if !pow_ok {
                                    return Err("RandomX PoW hash does not meet target".to_string());
                                }
                                for tx in &blk_txs {
                                    ChainState::preverify_tx_crypto(tx)?;
                                }
                                Ok(())
                            })
                            .await
                            .unwrap_or_else(|e| Err(format!("block verify task failed: {e}")));

                            if let Err(e) = crypto_ok {
                                report_gossip(
                                    &p2p_state,
                                    peer,
                                    message_id,
                                    GossipAcceptance::Reject,
                                )
                                .await;
                                warn!("Rejected P2P block from {peer}: {e}");
                                penalize_peer(&p2p_state, peer, 50, format!("invalid block: {e}"))
                                    .await;
                                continue;
                            }
                        }
                    }

                    let res = {
                        let mut chain = p2p_state.write_chain();
                        chain.ingest_block_inner(block, true)
                    };
                    match res {
                        Ok((ApplyOutcome::NeedSync, _)) => {
                            report_gossip(&p2p_state, peer, message_id, GossipAcceptance::Ignore)
                                .await;
                            info!("Missing parent for P2P block from {peer}; requesting headers");
                            request_headers_from(&p2p_state, peer).await;
                        }
                        Ok((ApplyOutcome::AlreadyKnown(_), _)) => {
                            report_gossip(&p2p_state, peer, message_id, GossipAcceptance::Ignore)
                                .await;
                        }
                        Ok((_, confirmed_txids)) => {
                            if !confirmed_txids.is_empty() {
                                let _ = p2p_state
                                    .net_tx
                                    .try_send(NetCommand::PruneDandelionTxs(confirmed_txids));
                            }
                            report_gossip(&p2p_state, peer, message_id, GossipAcceptance::Accept)
                                .await;
                        }
                        Err(e) => {
                            report_gossip(&p2p_state, peer, message_id, GossipAcceptance::Reject)
                                .await;
                            warn!("Rejected P2P block from {peer}: {e}");
                            penalize_peer(&p2p_state, peer, 50, format!("invalid block: {e}"))
                                .await;
                        }
                    }
                }
                NetEvent::TxReceived {
                    peer,
                    message_id,
                    tx,
                } => {
                    // Run cheap stateful check BEFORE STARK verification to defeat zero-penalty replay DoS.
                    let pre = {
                        let chain = p2p_state.read_chain();
                        chain.cheap_tx_precheck(&tx, false)
                    };
                    match pre {
                        Ok(Some(false)) => {
                            // Already in public mempool -> ignore duplicate without re-verifying STARK.
                            report_gossip(&p2p_state, peer, message_id, GossipAcceptance::Ignore)
                                .await;
                            continue;
                        }
                        Ok(Some(true)) => {
                            // Already STARK-verified in private stempool -> promote to mempool and Accept so Fluff propagates!
                            let promoted = {
                                let mut chain = p2p_state.write_chain();
                                chain.add_to_mempool_preverified(tx)
                            };
                            match promoted {
                                Ok((_, true)) => {
                                    report_gossip(
                                        &p2p_state,
                                        peer,
                                        message_id,
                                        GossipAcceptance::Accept,
                                    )
                                    .await;
                                }
                                _ => {
                                    report_gossip(
                                        &p2p_state,
                                        peer,
                                        message_id,
                                        GossipAcceptance::Ignore,
                                    )
                                    .await;
                                }
                            }
                            continue;
                        }
                        Err((e, should_penalize)) => {
                            if should_penalize {
                                report_gossip(
                                    &p2p_state,
                                    peer,
                                    message_id,
                                    GossipAcceptance::Reject,
                                )
                                .await;
                                warn!("Rejected invalid P2P fluff tx from {peer}: {e}");
                                penalize_peer(
                                    &p2p_state,
                                    peer,
                                    25,
                                    format!("invalid fluff tx: {e}"),
                                )
                                .await;
                            } else {
                                report_gossip(
                                    &p2p_state,
                                    peer,
                                    message_id,
                                    GossipAcceptance::Ignore,
                                )
                                .await;
                            }
                            continue;
                        }
                        Ok(None) => {}
                    }

                    let tx_verify = tx.clone();
                    let crypto_res =
                        tokio::task::spawn_blocking(move || ChainState::preverify_tx_crypto(&tx_verify))
                            .await
                            .unwrap_or_else(|e| Err(format!("tx verify task failed: {e}")));
                    if let Err(e) = crypto_res {
                        report_gossip(&p2p_state, peer, message_id, GossipAcceptance::Reject).await;
                        warn!("Rejected invalid P2P fluff tx from {peer}: {e}");
                        penalize_peer(&p2p_state, peer, 25, format!("invalid fluff tx: {e}")).await;
                        continue;
                    }
                    let res = {
                        let mut chain = p2p_state.write_chain();
                        chain.add_to_mempool_preverified(tx)
                    };
                    match res {
                        Ok((_, true)) => {
                            report_gossip(&p2p_state, peer, message_id, GossipAcceptance::Accept)
                                .await;
                        }
                        Ok((_, false)) => {
                            report_gossip(&p2p_state, peer, message_id, GossipAcceptance::Ignore)
                                .await;
                        }
                        Err((e, should_penalize)) => {
                            if should_penalize {
                                report_gossip(
                                    &p2p_state,
                                    peer,
                                    message_id,
                                    GossipAcceptance::Reject,
                                )
                                .await;
                                warn!("Rejected invalid P2P fluff tx from {peer}: {e}");
                                penalize_peer(
                                    &p2p_state,
                                    peer,
                                    25,
                                    format!("invalid fluff tx: {e}"),
                                )
                                .await;
                            } else {
                                report_gossip(
                                    &p2p_state,
                                    peer,
                                    message_id,
                                    GossipAcceptance::Ignore,
                                )
                                .await;
                            }
                        }
                    }
                }
                NetEvent::StemTxReceived { peer, tx } => {
                    // Run cheap stateful precheck BEFORE burning STARK CPU.
                    let pre = {
                        let chain = p2p_state.read_chain();
                        chain.cheap_tx_precheck(&tx, true)
                    };
                    match pre {
                        Ok(Some(false)) => {
                            // Already fluffed in public mempool -> ignore duplicate stem.
                            continue;
                        }
                        Ok(Some(true)) => {
                            // Stem routing loop detected -> immediately promote to mempool & fluff!
                            let promoted = {
                                let mut chain = p2p_state.write_chain();
                                chain.add_to_mempool_preverified(tx.clone())
                            };
                            if matches!(promoted, Ok((_, true))) {
                                let _ = p2p_state
                                    .net_tx
                                    .try_send(NetCommand::BroadcastTxFluff(tx));
                            }
                            continue;
                        }
                        Err((e, should_penalize)) => {
                            if should_penalize {
                                warn!("Dropped invalid Dandelion++ stem tx from {peer}: {e}");
                                penalize_peer(
                                    &p2p_state,
                                    peer,
                                    25,
                                    format!("invalid stem tx: {e}"),
                                )
                                .await;
                            }
                            continue;
                        }
                        Ok(None) => {}
                    }

                    let tx_verify = tx.clone();
                    let crypto_res =
                        tokio::task::spawn_blocking(move || ChainState::preverify_tx_crypto(&tx_verify))
                            .await
                            .unwrap_or_else(|e| Err(format!("stem tx verify task failed: {e}")));
                    if let Err(e) = crypto_res {
                        warn!("Dropped invalid Dandelion++ stem tx from {peer}: {e}");
                        penalize_peer(&p2p_state, peer, 25, format!("invalid stem tx: {e}")).await;
                        continue;
                    }
                    let res = {
                        let mut chain = p2p_state.write_chain();
                        chain.add_to_stempool_preverified(tx.clone())
                    };
                    match res {
                        Ok((_, true)) => {
                            let _ = p2p_state.net_tx.try_send(
                                NetCommand::ForwardValidatedStemTx {
                                    from_peer: peer,
                                    tx,
                                },
                            );
                        }
                        Ok((_, false)) => {}
                        Err((e, should_penalize)) => {
                            if should_penalize {
                                warn!("Dropped invalid Dandelion++ stem tx from {peer}: {e}");
                                penalize_peer(
                                    &p2p_state,
                                    peer,
                                    25,
                                    format!("invalid stem tx: {e}"),
                                )
                                .await;
                            }
                        }
                    }
                }
                NetEvent::SyncRequestReceived {
                    peer,
                    request,
                    channel,
                } => {
                    let response = {
                        let chain = p2p_state.read_chain();
                        match request {
                            SyncRequest::GetHeaders {
                                magic,
                                locator,
                                max_headers,
                            } => {
                                if magic != chain.network.magic() {
                                    SyncResponse::Error("network magic mismatch".into())
                                } else {
                                    let hdrs = chain.headers_after_locator(&locator, max_headers);
                                    info!(peer = %peer, count = hdrs.len(), "Serving Headers-First batch");
                                    SyncResponse::Headers(hdrs)
                                }
                            }
                            SyncRequest::GetBlocks { magic, hashes } => {
                                if magic != chain.network.magic() {
                                    SyncResponse::Error("network magic mismatch".into())
                                } else {
                                    // Deduplicate hashes & enforce strict serialized byte budget
                                    // (eliminates CBOR/wire batch overflow & 240 MiB amplification DoS!)
                                    let mut blocks = Vec::new();
                                    let mut seen_req = HashSet::new();
                                    let mut batch_bytes = 0usize;
                                    for h in hashes.into_iter().take(MAX_SYNC_BLOCKS_BATCH) {
                                        if !seen_req.insert(h) {
                                            continue;
                                        }
                                        if let Ok(Some(blk)) = chain.store.get_block(&h) {
                                            // Never serve STARK-pruned blocks for IBD
                                            let has_pruned_tx = blk
                                                .transactions
                                                .iter()
                                                .any(|t| t.stark_proof.is_empty());
                                            if has_pruned_tx {
                                                continue;
                                            }
                                            let sz = blk.serialized_size();
                                            if !blocks.is_empty()
                                                && batch_bytes + sz > MAX_SYNC_BLOCKS_BYTES
                                            {
                                                break;
                                            }
                                            batch_bytes = batch_bytes.saturating_add(sz);
                                            blocks.push(blk);
                                        }
                                    }
                                    info!(peer = %peer, count = blocks.len(), bytes = batch_bytes, "Serving full block batch");
                                    SyncResponse::Blocks(blocks)
                                }
                            }
                            SyncRequest::RelayStemTxPq { .. } => SyncResponse::StemAck,
                            SyncRequest::PqKeyExchange { .. } => SyncResponse::StemAck,
                            SyncRequest::GetPeers { .. } => SyncResponse::Peers(vec![]),
                        }
                    };
                    let _ = p2p_state
                        .net_tx
                        .try_send(NetCommand::SendSyncResponse { channel, response });
                }
                NetEvent::SyncResponseReceived { peer, response } => match response {
                    SyncResponse::Headers(headers) => {
                        if headers.is_empty() {
                            continue;
                        }
                        let batch_len = headers.len();
                        if batch_len > MAX_SYNC_HEADERS as usize {
                            warn!("Peer {peer} exceeded MAX_SYNC_HEADERS ({batch_len})");
                            penalize_peer(&p2p_state, peer, 50, "oversized sync header batch")
                                .await;
                            continue;
                        }
                        // Validate continuity, version, timestamp, ASERT target, and cumulative_work
                        // under brief read lock; defer expensive RandomX PoW checks to `spawn_blocking`!
                        let prep = {
                            let chain = p2p_state.read_chain();
                            let max_target = chain.network.max_target();
                            let walk_cap = chain.max_reorg_depth.saturating_add(64);
                            let now = unix_now();
                            let mut needed = Vec::new();
                            let mut to_verify_pow: Vec<(BlockHeader, Hash)> = Vec::new();
                            let mut err_msg: Option<String> = None;
                            let mut batch_by_height: HashMap<u64, Hash> = HashMap::new();
                            let mut last_valid_hash: Option<Hash> = None;

                            let (batch_base_parent, mut prev_state, mut rolling_ts) =
                                if let Some(first) = headers.first() {
                                    match chain.store.get_header(&first.prev_hash).ok().flatten() {
                                        Some(parent_hdr)
                                            if parent_hdr.height.checked_add(1)
                                                == Some(first.height) =>
                                        {
                                            let ts = chain.recent_timestamps_from_hash(
                                                &first.prev_hash,
                                                MTP_WINDOW,
                                            );
                                            (
                                                Some(first.prev_hash),
                                                Some((
                                                    first.prev_hash,
                                                    parent_hdr.height,
                                                    parent_hdr.timestamp,
                                                    parent_hdr.cumulative_work,
                                                )),
                                                ts,
                                            )
                                        }
                                        _ => {
                                            err_msg = Some(
                                                "disconnected or height-mismatched sync header batch"
                                                    .into(),
                                            );
                                            (None, None, Vec::new())
                                        }
                                    }
                                } else {
                                    (None, None, Vec::new())
                                };

                            if err_msg.is_none() {
                                for hdr in &headers {
                                    let Some((
                                        expected_prev,
                                        prev_height,
                                        prev_timestamp,
                                        prev_work,
                                    )) = prev_state
                                    else {
                                        err_msg = Some("missing parent state for header".into());
                                        needed.clear();
                                        break;
                                    };
                                    if hdr.version != 1 {
                                        err_msg = Some(format!(
                                            "sync header at height {} has unsupported version {}",
                                            hdr.height, hdr.version
                                        ));
                                        needed.clear();
                                        break;
                                    }
                                    if hdr.prev_hash != expected_prev
                                        || prev_height.checked_add(1) != Some(hdr.height)
                                    {
                                        err_msg = Some("discontinuous sync headers".into());
                                        needed.clear();
                                        break;
                                    }
                                    if let Err(e) = validate_timestamp(hdr.timestamp, &rolling_ts, now) {
                                        err_msg = Some(format!(
                                            "sync header at height {} invalid timestamp: {e}",
                                            hdr.height
                                        ));
                                        needed.clear();
                                        break;
                                    }
                                    let expected_target = compute_next_target(
                                        &chain.asert_anchor,
                                        prev_height,
                                        prev_timestamp,
                                        max_target,
                                    );
                                    if hdr.target < MIN_TARGET
                                        || hdr.target > max_target
                                        || hdr.target != expected_target
                                    {
                                        err_msg = Some(format!(
                                            "sync header at height {} failed ASERT target check",
                                            hdr.height
                                        ));
                                        needed.clear();
                                        break;
                                    }
                                    let expected_work =
                                        prev_work.saturating_add_u128(target_to_work(expected_target));
                                    if hdr.cumulative_work != expected_work {
                                        err_msg = Some(format!(
                                            "sync header at height {} cumulative_work mismatch",
                                            hdr.height
                                        ));
                                        needed.clear();
                                        break;
                                    }
                                    let hash = hdr.hash();
                                    batch_by_height.insert(hdr.height, hash);
                                    last_valid_hash = Some(hash);
                                    rolling_ts.push(hdr.timestamp);
                                    if rolling_ts.len() > MTP_WINDOW {
                                        rolling_ts.remove(0);
                                    }
                                    prev_state =
                                        Some((hash, hdr.height, hdr.timestamp, hdr.cumulative_work));

                                    let is_canonical = chain
                                        .store
                                        .get_hash_by_height(hdr.height)
                                        .ok()
                                        .flatten()
                                        == Some(hash);
                                    let has_header =
                                        chain.store.get_header(&hash).ok().flatten().is_some();
                                    let has_block =
                                        chain.store.get_block(&hash).ok().flatten().is_some();

                                    if !has_header {
                                        let seed_h = derive_seed_height(hdr.height);
                                        let seed_blk_hash =
                                            batch_by_height.get(&seed_h).copied().or_else(|| {
                                                let mut cur = batch_base_parent?;
                                                for _ in 0..walk_cap {
                                                    let Ok(Some(anc)) = chain.store.get_header(&cur)
                                                    else {
                                                        break;
                                                    };
                                                    if anc.height == seed_h {
                                                        return Some(cur);
                                                    }
                                                    if anc.height < seed_h || anc.height == 0 {
                                                        break;
                                                    }
                                                    if chain
                                                        .store
                                                        .get_hash_by_height(anc.height)
                                                        .ok()
                                                        .flatten()
                                                        == Some(cur)
                                                    {
                                                        return chain
                                                            .store
                                                            .get_hash_by_height(seed_h)
                                                            .ok()
                                                            .flatten();
                                                    }
                                                    cur = anc.prev_hash;
                                                }
                                                chain.store.get_hash_by_height(seed_h).ok().flatten()
                                            });

                                        let Some(sb_hash) = seed_blk_hash else {
                                            err_msg = Some(format!(
                                                "missing RandomX epoch seed block at height {seed_h} for header {}",
                                                hdr.height
                                            ));
                                            needed.clear();
                                            break;
                                        };
                                        let seed_key = derive_seed_key(chain.network, &sb_hash);
                                        to_verify_pow.push((hdr.clone(), seed_key));
                                    }

                                    if !is_canonical && !has_block {
                                        needed.push(hash);
                                    }
                                    if needed.len() >= MAX_SYNC_BLOCKS_BATCH {
                                        break;
                                    }
                                }
                            }
                            (
                                chain.network.magic(),
                                Arc::clone(&chain.pow),
                                needed,
                                to_verify_pow,
                                last_valid_hash,
                                err_msg,
                            )
                        };
                        let (magic, pow, needed_hashes, to_verify_pow, last_valid_hash, bad_reason) =
                            prep;
                        if let Some(reason) = bad_reason {
                            warn!("Peer {peer} sent invalid headers: {reason}");
                            penalize_peer(&p2p_state, peer, 50, reason).await;
                            continue;
                        }
                        if !to_verify_pow.is_empty() {
                            let pow_res = tokio::task::spawn_blocking(move || {
                                for (hdr, seed_key) in to_verify_pow {
                                    let ok = pow
                                        .try_verify_header(&hdr, seed_key)
                                        .map_err(|e| format!("RandomX error: {e}"))?;
                                    if !ok {
                                        return Err(format!(
                                            "sync header at height {} failed RandomX PoW",
                                            hdr.height
                                        ));
                                    }
                                }
                                Ok(())
                            })
                            .await
                            .unwrap_or_else(|e| Err(format!("header PoW verify failed: {e}")));
                            if let Err(reason) = pow_res {
                                warn!("Peer {peer} sent invalid headers: {reason}");
                                penalize_peer(&p2p_state, peer, 50, reason).await;
                                continue;
                            }
                        }
                        if let Some(lh) = last_valid_hash {
                            let mut tips = p2p_state
                                .peer_sync_tips
                                .write()
                                .unwrap_or_else(|e| e.into_inner());
                            if tips.len() >= 128 && !tips.contains_key(&peer) {
                                if let Some(&k) = tips.keys().next() {
                                    tips.remove(&k);
                                }
                            }
                            tips.insert(peer, lh);
                        }
                        if !needed_hashes.is_empty() {
                            info!(
                                peer = %peer,
                                count = needed_hashes.len(),
                                "Headers-First PoW verified; requesting full blocks"
                            );
                            let _ = p2p_state.net_tx.try_send(NetCommand::SendSyncRequest {
                                peer,
                                request: SyncRequest::GetBlocks {
                                    magic,
                                    hashes: needed_hashes,
                                },
                            });
                        } else if batch_len == MAX_SYNC_HEADERS as usize {
                            // We already hold these side blocks; advance GetHeaders cursor along this fork!
                            request_headers_from(&p2p_state, peer).await;
                        }
                    }
                    SyncResponse::Blocks(blocks) => {
                        if blocks.is_empty() {
                            continue;
                        }
                        if blocks.len() > MAX_SYNC_BLOCKS_BATCH {
                            warn!("Peer {peer} exceeded MAX_SYNC_BLOCKS_BATCH ({})", blocks.len());
                            penalize_peer(&p2p_state, peer, 50, "oversized sync block batch")
                                .await;
                            continue;
                        }
                        // Pre-verify all block transactions off-lock BEFORE acquiring write_chain()
                        // so large sync batches do not stall RPC or Tokio worker threads.
                        let txs_to_verify: Vec<Transaction> = blocks
                            .iter()
                            .flat_map(|b| b.transactions.iter().cloned())
                            .collect();
                        if !txs_to_verify.is_empty() {
                            let tx_ok = tokio::task::spawn_blocking(move || {
                                for tx in &txs_to_verify {
                                    ChainState::preverify_tx_crypto(tx)?;
                                }
                                Ok(())
                            })
                            .await
                            .unwrap_or_else(|e| Err(format!("sync tx verify task failed: {e}")));
                            if let Err(e) = tx_ok {
                                warn!("Sync block batch from {peer} failed tx STARK verify: {e}");
                                penalize_peer(
                                    &p2p_state,
                                    peer,
                                    50,
                                    format!("bad sync block tx: {e}"),
                                )
                                .await;
                                continue;
                            }
                        }

                        // Pre-verify PoW off-lock per block sequentially as we apply them,
                        // keeping write_chain() lock windows minimal.
                        let count = blocks.len();
                        let mut applied_any = false;
                        let mut last_applied_hash: Option<Hash> = None;
                        let mut all_confirmed_txids: Vec<Hash> = Vec::new();
                        let mut rejected_err: Option<String> = None;
                        for blk in blocks {
                            let pow_prep = {
                                let chain = p2p_state.read_chain();
                                let bh = blk.header.hash();
                                if chain.store.get_block(&bh).ok().flatten().is_some() {
                                    None
                                } else {
                                    let sk = chain.seed_key_for_parent(
                                        &blk.header.prev_hash,
                                        blk.header.height,
                                    );
                                    Some((Arc::clone(&chain.pow), blk.header.clone(), sk))
                                }
                            };
                            let mut pow_verified = false;
                            if let Some((pow, hdr, sk)) = pow_prep {
                                let pow_res = tokio::task::spawn_blocking(move || {
                                    let ok = pow
                                        .try_verify_header(&hdr, sk)
                                        .map_err(|e| format!("RandomX error: {e}"))?;
                                    if !ok {
                                        return Err("RandomX PoW hash does not meet target".into());
                                    }
                                    Ok(())
                                })
                                .await
                                .unwrap_or_else(|e| Err(format!("sync PoW verify failed: {e}")));
                                if let Err(e) = pow_res {
                                    rejected_err = Some(e);
                                    break;
                                }
                                pow_verified = true;
                            }
                            let bh = blk.header.hash();
                            let ingest_res = {
                                let mut chain = p2p_state.write_chain();
                                chain.ingest_block_inner(blk, pow_verified)
                            };
                            match ingest_res {
                                Ok((
                                    ApplyOutcome::ExtendedTip(_)
                                    | ApplyOutcome::Reorged { .. }
                                    | ApplyOutcome::StoredSideBlock(_),
                                    confirmed,
                                )) => {
                                    applied_any = true;
                                    last_applied_hash = Some(bh);
                                    all_confirmed_txids.extend(confirmed);
                                }
                                Ok(_) => {}
                                Err(e) => {
                                    rejected_err = Some(e);
                                    break;
                                }
                            }
                        }
                        if !all_confirmed_txids.is_empty() {
                            let _ = p2p_state
                                .net_tx
                                .try_send(NetCommand::PruneDandelionTxs(all_confirmed_txids));
                        }
                        if let Some(lh) = last_applied_hash {
                            p2p_state
                                .peer_sync_tips
                                .write()
                                .unwrap_or_else(|e| e.into_inner())
                                .insert(peer, lh);
                        }
                        if let Some(e) = rejected_err {
                            warn!("Sync block from {peer} rejected: {e}");
                            penalize_peer(&p2p_state, peer, 50, format!("bad sync block: {e}"))
                                .await;
                        } else if applied_any && count > 0 {
                            request_headers_from(&p2p_state, peer).await;
                        }
                    }
                    SyncResponse::StemAck | SyncResponse::Peers(_) | SyncResponse::PqKeyAck { .. } => {}
                    SyncResponse::Error(err) => {
                        warn!("Sync error from {peer}: {err}");
                    }
                },
            }
        }
    });

    let router = Router::new()
        .route("/status", get(rpc_status))
        .route("/get_block_template", post(rpc_get_block_template))
        .route("/submit_block", post(rpc_submit_block))
        .route("/submit_tx", post(rpc_submit_tx))
        .route("/dial", post(rpc_dial))
        .route("/check_nullifiers", post(rpc_check_nullifiers))
        .route("/archival_outputs", get(rpc_archival_outputs))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&app_state),
            rpc_security_middleware,
        ))
        .layer(DefaultBodyLimit::max(MAX_RPC_BODY_BYTES))
        .with_state(app_state);

    if let Some(sock_path) = args.rpc_unix {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if sock_path.exists() {
                let _ = std::fs::remove_file(&sock_path);
            }
            if let Some(parent) = sock_path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            let listener = tokio::net::UnixListener::bind(&sock_path)?;
            std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))?;
            info!(
                socket = %sock_path.display(),
                "Authenticated Unix Domain Socket RPC listening (mode 0600, zero TCP exposure)"
            );
            if let Err(e) = axum::serve(listener, router).await {
                error!("Unix RPC server exited: {e}");
            }
        }
        #[cfg(not(unix))]
        {
            let _ = sock_path;
            anyhow::bail!("--rpc-unix is only supported on Unix systems");
        }
    } else {
        let rpc_addr: SocketAddr = format!("127.0.0.1:{rpc_port}").parse()?;
        info!("Hardened Cookie-Auth JSON-RPC listening on http://{rpc_addr}");
        let listener = tokio::net::TcpListener::bind(rpc_addr).await?;
        if let Err(e) = axum::serve(listener, router).await {
            error!("RPC server exited: {e}");
        }
    }
    Ok(())
}
