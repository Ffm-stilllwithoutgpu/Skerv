//! `skrvd` — Skerv (SKRV) hardened post-quantum full node daemon.
//!
//! Security & Consensus Guarantees:
//! - Full consensus validation (upstream C++ RandomX PoW with 2-epoch LRU cache, integer
//!   Absolute ASERT, MTP-11, uniform dynamic fee, 100-slot FIFO fee buffer, Depth-40 AOCL
//!   Mutator Set with 64-block anchor window, cryptographic coinbase commitment verification,
//!   CVE-2012-2459-proof Merkle root, strict constant-shape 2-in/2-out ML-KEM-1024 tx
//!   verification, and full-soundness Miden VM BLAKE3-256 FRI ZK-STARK).
//! - Headers-First Initial Block Download (IBD) with header PoW/target pre-validation and
//!   Bitcoin-Core-style peer misbehavior banning.
//! - Heaviest-Cumulative-Work fork choice with atomic `redb` chain reorganizations, epoch-safe
//!   RandomX seed resolution across forks, and rolling Anti-51% max-reorg-depth finality guard.
//! - Hardened RPC: mandatory 256-bit Cookie/Bearer Auth (`0600` `.rpc_cookie`, constant-time
//!   comparison), strict Anti-DNS-Rebinding `Host`/`Origin` enforcement, optional Unix Domain
//!   Socket (`--rpc-unix`, mode `0600`), and strict RPC query bounds.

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
    block_subsidy, compute_next_target, compute_next_uniform_fee, genesis_block, target_to_work,
    validate_timestamp, AsertAnchor, Block, BlockHeader, CoinbaseTx, FeeRingBuffer, Hash, Network,
    NodeMode, Transaction, COINBASE_MATURITY, DEFAULT_MAX_REORG_DEPTH, DEFAULT_P2P_PORT,
    DEFAULT_RPC_PORT, EXACT_MAX_SUPPLY, FEE_FLOOR, MAX_BLOCK_SIZE, MAX_COINBASE_EXTRA_DATA,
    MAX_FUTURE_BLOCK_TIME_SECS, MAX_MEMPOOL_TXS, MAX_RPC_ARCHIVAL_RANGE, MAX_RPC_NULLIFIER_BATCH,
    MAX_STARK_PROOF_SIZE, MAX_WIRE_MESSAGE_SIZE, MIN_TARGET, MTP_WINDOW, TESTNET_P2P_PORT,
    TESTNET_RPC_PORT,
};
use skerv_crypto::{
    hash_to_word, word_to_hash, zk_note_commitment, MutatorSet, StarkProof, StarkVerifier,
    StealthAddress, TxPublicInputs, MLKEM1024_CT_LEN, NOTE_CIPHERTEXT_FIXED_LEN,
};
use skerv_net::{
    Multiaddr, NetCommand, NetConfig, NetEvent, PeerId, SkervNetwork, SyncRequest, SyncResponse,
};
use skerv_pow::{derive_seed_height, derive_seed_key, PowMode, RandomXEngine};
use skerv_storage::{ArchivedStealthRecord, ChainStore, StateSnapshot};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use tokio::sync::mpsc;
use tracing::{error, info, warn};

const MAX_SYNC_HEADERS: u32 = 256;
const MAX_SYNC_BLOCKS_BATCH: usize = 32;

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
#[command(name = "skrvd", about = "Skerv (SKRV) hardened post-quantum full node daemon")]
struct Args {
    /// Network to join (mainnet or testnet).
    #[arg(long, value_enum, default_value = "mainnet")]
    network: CliNetwork,

    /// Node storage/operating mode (archival by default so local wallets can scan immediately).
    #[arg(long, value_enum, default_value = "archival")]
    mode: CliMode,

    /// Data directory for chain database, .rpc_cookie, and peers.dat.
    #[arg(long, default_value = "./skerv-data")]
    data_dir: PathBuf,

    /// P2P listen port (default: 19471 mainnet, 29471 testnet).
    #[arg(long)]
    p2p_port: Option<u16>,

    /// Local-only RPC port on 127.0.0.1 (default: 19472 mainnet, 29472 testnet).
    /// Disabled automatically when `--rpc-unix` is specified.
    #[arg(long)]
    rpc_port: Option<u16>,

    /// Optional Unix Domain Socket path for RPC (mode 0600, zero TCP/localhost exposure on Unix).
    #[arg(long)]
    rpc_unix: Option<PathBuf>,

    /// Optional static RPC bearer token (if omitted, generates a fresh 256-bit `<data-dir>/.rpc_cookie`).
    #[arg(long, env = "SKERV_RPC_TOKEN")]
    rpc_token: Option<String>,

    /// Enable strict Tor/I2P isolation mode (127.0.0.1 TCP+Noise+Yamux only, refuses clearnet).
    #[arg(long, default_value_t = false)]
    tor: bool,

    /// Optional SOCKS5 proxy address (e.g. 127.0.0.1:9050 for Tor).
    #[arg(long)]
    proxy: Option<String>,

    /// Maximum automatic reorg depth (rolling finality guard against deep 51% attacks).
    #[arg(long, default_value_t = DEFAULT_MAX_REORG_DEPTH)]
    max_reorg_depth: u64,

    /// Manual bootstrap peer multiaddrs (repeatable).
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
    pow: RandomXEngine,
    tip_header: BlockHeader,
    mutator_set: MutatorSet,
    fee_ring: FeeRingBuffer,
    asert_anchor: AsertAnchor,
    max_reorg_depth: u64,
    mempool: HashMap<Hash, Transaction>,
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
        // `skrvd` always verifies in Light mode (2-epoch LRU cache, ~256-512 MiB RAM, ~15ms/block)
        // so running `skrvd` alongside `skrv-miner` never double-allocates 4.2 GiB of RAM!
        let pow = RandomXEngine::new(PowMode::Light);

        let genesis = genesis_block(network);
        let asert_anchor = AsertAnchor {
            height: 0,
            parent_timestamp: genesis.header.timestamp - skerv_core::TARGET_BLOCK_TIME_SECS,
            target: genesis.header.target,
        };

        let (tip_header, mutator_set, fee_ring) = match store.get_tip_height()? {
            None => {
                let ms = MutatorSet::new();
                let ring = FeeRingBuffer::new();
                store.put_block(&genesis, &[], &ms, &ring)?;
                (genesis.header, ms, ring)
            }
            Some(tip_h) => {
                let hash = store
                    .get_hash_by_height(tip_h)?
                    .ok_or_else(|| anyhow::anyhow!("missing tip hash at height {tip_h}"))?;
                let hdr = store
                    .get_header(&hash)?
                    .ok_or_else(|| anyhow::anyhow!("missing tip header at height {tip_h}"))?;
                let ms = store.get_mutator_set()?.unwrap_or_else(MutatorSet::new);
                let ring = store.get_fee_ring()?.unwrap_or_else(FeeRingBuffer::new);
                (hdr, ms, ring)
            }
        };

        Ok(Self {
            network,
            store,
            pow,
            tip_header,
            mutator_set,
            fee_ring,
            asert_anchor,
            max_reorg_depth,
            mempool: HashMap::new(),
        })
    }

    fn build_block_locator(&self) -> Vec<Hash> {
        let mut locator = Vec::new();
        let mut h = self.tip_header.height;
        let mut step = 1u64;

        loop {
            if let Ok(Some(hash)) = self.store.get_hash_by_height(h) {
                locator.push(hash);
            }
            if h == 0 {
                break;
            }
            if locator.len() >= 10 {
                step = step.saturating_mul(2);
            }
            h = h.saturating_sub(step);
        }
        locator
    }

    fn headers_after_locator(&self, locator: &[Hash], max_headers: u32) -> Vec<BlockHeader> {
        let mut start_height = 1u64;
        for hash in locator {
            if let Ok(Some(hdr)) = self.store.get_header(hash) {
                if self.store.get_hash_by_height(hdr.height).ok().flatten() == Some(*hash) {
                    start_height = hdr.height + 1;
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

    fn next_uniform_fee(&self) -> u64 {
        let prev_size = self
            .store
            .get_block(&self.tip_header.hash())
            .ok()
            .flatten()
            .map(|b| b.serialized_size())
            .unwrap_or(0);
        compute_next_uniform_fee(self.tip_header.uniform_fee, prev_size)
    }

    /// Evict mempool transactions whose anchor expired from the 64-block window or whose
    /// nullifiers have already been spent on the canonical chain (prevents mempool exhaustion DoS).
    fn prune_mempool(&mut self) {
        self.mempool.retain(|_, tx| {
            if !self
                .mutator_set
                .anchor_window
                .contains(tx.anchor_height, &tx.anchor_root)
            {
                return false;
            }
            for inp in &tx.inputs {
                if self
                    .store
                    .is_nullifier_spent(&inp.removal_record.nullifier_commitment)
                    .unwrap_or(true)
                {
                    return false;
                }
            }
            true
        });
    }

    /// Strict constant-shape transaction validation (anti-bloat, ML-KEM-1024 ciphertext shape,
    /// zero-saturation nullifier check, non-malleable payload binding, and full in-circuit
    /// Miden VM BLAKE3-256 FRI ZK-STARK verification).
    fn validate_tx_against<F>(
        mutator_set: &MutatorSet,
        tx: &Transaction,
        expected_fee: Option<u64>,
        is_spent: F,
    ) -> Result<(), String>
    where
        F: Fn(&Hash) -> bool,
    {
        if tx.version != 1 {
            return Err(format!("unsupported tx version {}", tx.version));
        }
        if tx.fee < FEE_FLOOR {
            return Err(format!(
                "tx fee {} below mandatory fee floor {}",
                tx.fee, FEE_FLOOR
            ));
        }
        if let Some(req_fee) = expected_fee {
            if tx.fee != req_fee {
                return Err(format!(
                    "uniform fee mismatch: tx pays {}, block requires {}",
                    tx.fee, req_fee
                ));
            }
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

    /// Validate and insert `tx` into the mempool.
    /// Returns `(txid, true)` if newly admitted, or `(txid, false)` if already present
    /// (preventing infinite Dandelion++ stem forwarding loops).
    fn add_to_mempool(&mut self, tx: Transaction) -> Result<(Hash, bool), String> {
        let txid = tx.txid();
        if self.mempool.contains_key(&txid) {
            return Ok((txid, false));
        }
        if self.mempool.len() >= MAX_MEMPOOL_TXS {
            self.prune_mempool();
            if self.mempool.len() >= MAX_MEMPOOL_TXS {
                let next_fee = self.next_uniform_fee();
                self.mempool.retain(|_, existing| existing.fee == next_fee);
            }
            if self.mempool.len() >= MAX_MEMPOOL_TXS {
                return Err("mempool is full".into());
            }
        }
        // Reject transactions conflicting with an already-queued mempool nullifier
        let mempool_nfs: HashSet<Hash> = self
            .mempool
            .values()
            .flat_map(|t| t.inputs.iter().map(|i| i.removal_record.nullifier_commitment))
            .collect();
        Self::validate_tx_against(&self.mutator_set, &tx, None, |nf| {
            mempool_nfs.contains(nf) || self.store.is_nullifier_spent(nf).unwrap_or(true)
        })?;
        self.mempool.insert(txid, tx);
        Ok((txid, true))
    }

    fn build_block_template(&self, miner_address: &str) -> Result<(Block, Hash), String> {
        let addr = StealthAddress::decode(miner_address)
            .map_err(|e| format!("invalid miner stealth address: {e}"))?;
        let next_height = self.tip_header.height + 1;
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
        let mut block_spent_nfs: HashSet<Hash> = HashSet::new();

        for tx in self.mempool.values() {
            if tx.fee != uniform_fee {
                continue;
            }
            let sz = tx.serialized_size();
            if running_size + sz > MAX_BLOCK_SIZE {
                continue;
            }
            let valid = Self::validate_tx_against(&self.mutator_set, tx, Some(uniform_fee), |nf| {
                block_spent_nfs.contains(nf) || self.store.is_nullifier_spent(nf).unwrap_or(true)
            });
            if valid.is_err() {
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
            if !tx_ok {
                temp_ms = snap;
                continue;
            }
            for inp in &tx.inputs {
                block_spent_nfs.insert(inp.removal_record.nullifier_commitment);
            }
            for out in &tx.outputs {
                temp_ms.add_commitment(out.commitment);
            }
            running_size += sz;
            selected_txs.push(tx.clone());
        }

        let subsidy = block_subsidy(next_height);
        let mature_fee_payout = self.fee_ring.next_block_payout();
        let total_reward = subsidy.saturating_add(mature_fee_payout);

        let (cb_output_opt, cb_owner_pk, cb_randomness) = if total_reward > 0 {
            let (cb_out, cb_note, cb_pk) = addr
                .create_stealth_output(total_reward, next_height + COINBASE_MATURITY)
                .map_err(|e| format!("failed to build coinbase stealth output: {e}"))?;
            temp_ms.add_commitment(cb_out.commitment);
            (Some(cb_out), cb_pk, cb_note.randomness)
        } else {
            (None, Hash::ZERO, [0u8; 32])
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

    #[allow(clippy::too_many_arguments)]
    fn validate_block_transition<F>(
        &self,
        block: &Block,
        parent_header: &BlockHeader,
        parent_block_size: usize,
        recent_timestamps: &[i64],
        prev_ms: &MutatorSet,
        prev_ring: &FeeRingBuffer,
        seed_key: Hash,
        base_is_spent: F,
    ) -> Result<(StateSnapshot, Vec<ArchivedStealthRecord>, Vec<Hash>), String>
    where
        F: Fn(&Hash) -> bool,
    {
        let h = block.header.height;
        if block.header.version != 1 {
            return Err(format!("unsupported header version {}", block.header.version));
        }
        if h != parent_header.height + 1 {
            return Err(format!(
                "unexpected block height {h}, expected {}",
                parent_header.height + 1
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

        if !self.pow.verify_header(&block.header, seed_key) {
            return Err("RandomX PoW hash does not meet target".into());
        }

        let expected_fee = compute_next_uniform_fee(parent_header.uniform_fee, parent_block_size);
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
            // CRITICAL CONSENSUS INVARIANT: Cryptographically verify that `cb_out.commitment`
            // opens to EXACTLY `(expected_reward, h + COINBASE_MATURITY, owner_pk, randomness)`.
            // Prevents malicious miners from printing hidden coins or bypassing 60-block maturity
            // while preserving 100% miner stealth unlinkability!
            let owner_pk_w = hash_to_word(&block.coinbase.owner_pk)
                .ok_or_else(|| "non-canonical coinbase owner_pk".to_string())?;
            let rand_w = hash_to_word(&Hash(block.coinbase.randomness))
                .ok_or_else(|| "non-canonical coinbase randomness".to_string())?;
            let expected_cb_commit = word_to_hash(zk_note_commitment(
                expected_reward,
                h + COINBASE_MATURITY,
                owner_pk_w,
                rand_w,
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
        let mut block_seen_nfs: HashSet<Hash> = HashSet::new();
        let mut total_collected_fees = 0u64;

        for tx in &block.transactions {
            Self::validate_tx_against(prev_ms, tx, Some(expected_fee), |nf| {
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
                let leaf_idx = next_ms.add_commitment(out.commitment);
                archived.push(ArchivedStealthRecord {
                    block_height: h,
                    aocl_leaf_index: leaf_idx,
                    output: out.clone(),
                });
            }
            total_collected_fees = total_collected_fees.saturating_add(tx.fee);
        }

        if let Some(ref cb_out) = block.coinbase.output {
            let leaf_idx = next_ms.add_commitment(cb_out.commitment);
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

    fn ingest_block(&mut self, block: Block) -> Result<ApplyOutcome, String> {
        let block_hash = block.header.hash();

        if self
            .store
            .get_hash_by_height(block.header.height)
            .ok()
            .flatten()
            == Some(block_hash)
        {
            return Ok(ApplyOutcome::AlreadyKnown(block_hash));
        }

        if block.header.prev_hash == self.tip_header.hash() {
            let parent_size = self
                .store
                .get_block(&self.tip_header.hash())
                .ok()
                .flatten()
                .map(|b| b.serialized_size())
                .unwrap_or(0);
            let recent_ts = self.recent_timestamps_at(self.tip_header.height, MTP_WINDOW);
            let seed_key = self.seed_key_for_height(block.header.height);

            let (snap, archived, _) = self.validate_block_transition(
                &block,
                &self.tip_header,
                parent_size,
                &recent_ts,
                &self.mutator_set,
                &self.fee_ring,
                seed_key,
                |nf| self.store.is_nullifier_spent(nf).unwrap_or(true),
            )?;

            self.store
                .put_block(&block, &archived, &snap.mutator_set, &snap.fee_ring)
                .map_err(|e| format!("storage write failed: {e}"))?;

            for tx in &block.transactions {
                self.mempool.remove(&tx.txid());
            }

            let h = block.header.height;
            self.tip_header = block.header;
            self.mutator_set = snap.mutator_set;
            self.fee_ring = snap.fee_ring;
            self.prune_mempool();

            info!(
                height = h,
                hash = %block_hash,
                txs = block.transactions.len(),
                "Accepted block extending canonical tip"
            );
            return Ok(ApplyOutcome::ExtendedTip(block_hash));
        }

        let Some(parent_blk) = self
            .store
            .get_block(&block.header.prev_hash)
            .ok()
            .flatten()
        else {
            return Ok(ApplyOutcome::NeedSync);
        };

        // Strict anti-disk-spam & consensus pre-validation BEFORE persisting any side block,
        // including coinbase reward/commitment, Merkle root, fee, timestamp, and fork-accurate RandomX PoW!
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
        if h != parent_blk.header.height + 1 {
            return Err("side block height mismatch".into());
        }
        if block.header.timestamp > unix_now().saturating_add(MAX_FUTURE_BLOCK_TIME_SECS) {
            return Err("side block timestamp exceeds future cap".into());
        }
        if self.store.get_hash_by_height(parent_blk.header.height).ok().flatten()
            == Some(parent_blk.header.hash())
        {
            let recent_ts = self.recent_timestamps_at(parent_blk.header.height, MTP_WINDOW);
            validate_timestamp(block.header.timestamp, &recent_ts, unix_now())
                .map_err(|e| format!("side block timestamp invalid: {e}"))?;
        }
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
        let expected_fee =
            compute_next_uniform_fee(parent_blk.header.uniform_fee, parent_blk.serialized_size());
        if block.header.uniform_fee != expected_fee {
            return Err("side block uniform fee mismatch".into());
        }
        let expected_merkle = Block::compute_tx_merkle_root(&block.coinbase, &block.transactions);
        if block.header.tx_merkle_root != expected_merkle {
            return Err("side block tx_merkle_root mismatch".into());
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
            let owner_pk_w = hash_to_word(&block.coinbase.owner_pk)
                .ok_or_else(|| "side block non-canonical coinbase owner_pk".to_string())?;
            let rand_w = hash_to_word(&Hash(block.coinbase.randomness))
                .ok_or_else(|| "side block non-canonical coinbase randomness".to_string())?;
            let expected_cb_commit = word_to_hash(zk_note_commitment(
                block.coinbase.reward,
                h + COINBASE_MATURITY,
                owner_pk_w,
                rand_w,
            ));
            if cb_out.commitment != expected_cb_commit {
                return Err("side block coinbase commitment mismatch".into());
            }
        } else if block.coinbase.output.is_some() {
            return Err("side block zero-reward block must not contain a coinbase output".into());
        }

        let seed_key = self.seed_key_for_parent(&block.header.prev_hash, h);
        if !self.pow.verify_header(&block.header, seed_key) {
            return Err("side block failed RandomX PoW check".into());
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
        Ok(ApplyOutcome::StoredSideBlock(block_hash))
    }

    fn reorg_to_tip(&mut self, new_tip_block: Block) -> Result<ApplyOutcome, String> {
        let mut branch_rev = vec![new_tip_block];
        let common_ancestor_header: BlockHeader;
        let common_ancestor_size: usize;

        loop {
            let cur = branch_rev.last().unwrap();
            let prev_hash = cur.header.prev_hash;
            let Some(prev_blk) = self
                .store
                .get_block(&prev_hash)
                .map_err(|e| format!("storage read error during reorg: {e}"))?
            else {
                return Ok(ApplyOutcome::NeedSync);
            };

            let is_canonical = self
                .store
                .get_hash_by_height(prev_blk.header.height)
                .ok()
                .flatten()
                == Some(prev_hash);

            if is_canonical {
                common_ancestor_size = prev_blk.serialized_size();
                common_ancestor_header = prev_blk.header;
                break;
            }
            branch_rev.push(prev_blk);
        }

        let reorg_depth = self
            .tip_header
            .height
            .saturating_sub(common_ancestor_header.height);
        if self.max_reorg_depth > 0 && reorg_depth > self.max_reorg_depth {
            return Err(format!(
                "anti-51% finality guard rejected deep reorg of {reorg_depth} blocks (max {})",
                self.max_reorg_depth
            ));
        }

        branch_rev.reverse();
        let branch_blocks = branch_rev;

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
        let mut parent_sz = common_ancestor_size;
        let mut cur_ms = anc_snap.mutator_set;
        let mut cur_ring = anc_snap.fee_ring;

        let mut snapshots = Vec::with_capacity(branch_blocks.len());
        let mut archived_per_block = Vec::with_capacity(branch_blocks.len());
        let mut branch_spent_nfs: HashSet<Hash> = HashSet::new();
        let anc_h = common_ancestor_header.height;

        for blk in &branch_blocks {
            let seed_key = self.seed_key_for_branch(blk.header.height, &branch_blocks);
            let (snap, archived, blk_nfs) = self.validate_block_transition(
                blk,
                &parent_hdr,
                parent_sz,
                &rolling_ts,
                &cur_ms,
                &cur_ring,
                seed_key,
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
            parent_sz = blk.serialized_size();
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

        let new_tip_hdr = branch_blocks.last().unwrap().header.clone();
        let new_tip_hash = new_tip_hdr.hash();
        let new_height = new_tip_hdr.height;

        self.tip_header = new_tip_hdr;
        self.mutator_set = cur_ms;
        self.fee_ring = cur_ring;

        for blk in &branch_blocks {
            for tx in &blk.transactions {
                self.mempool.remove(&tx.txid());
            }
        }
        self.prune_mempool();
        for tx in orphaned_txs {
            let _ = self.add_to_mempool(tx);
        }

        warn!(
            ancestor_height = common_ancestor_header.height,
            reorg_depth,
            old_height = old_tip_height,
            new_height,
            new_tip = %new_tip_hash,
            "Atomic chain reorganization (Reorg) committed"
        );

        Ok(ApplyOutcome::Reorged {
            old_height: old_tip_height,
            new_height,
            new_tip: new_tip_hash,
        })
    }
}

struct AppState {
    peer_id: PeerId,
    chain: RwLock<ChainState>,
    net_tx: mpsc::Sender<NetCommand>,
    rpc_token: String,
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

    // 3. Mandatory constant-time 256-bit Bearer token authentication (.rpc_cookie)
    let auth_header = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    let expected = app.rpc_token.as_bytes();
    let provided = auth_header.as_bytes();
    let authorized = provided.len() == expected.len() && bool::from(provided.ct_eq(expected));
    if !authorized {
        return Err((StatusCode::UNAUTHORIZED, "missing or invalid RPC bearer token"));
    }

    Ok(next.run(req).await)
}

#[derive(Serialize)]
struct StatusResponse {
    peer_id: String,
    network: String,
    mode: String,
    height: u64,
    tip_hash: String,
    cumulative_work: String,
    target: String,
    uniform_fee: u64,
    mutator_set_root: String,
    aocl_root: String,
    mempool_size: usize,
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
        peer_id: app.peer_id.to_string(),
        network: format!("{:?}", chain.network),
        mode: format!("{:?}", chain.store.mode()),
        height: chain.tip_header.height,
        tip_hash: chain.tip_header.hash().to_hex(),
        cumulative_work: chain.tip_header.cumulative_work.to_string(),
        target: format!("{:032x}", chain.tip_header.target),
        uniform_fee: chain.next_uniform_fee(),
        mutator_set_root: chain.mutator_set.root().to_hex(),
        aocl_root: chain.mutator_set.aocl_root().to_hex(),
        mempool_size: chain.mempool.len(),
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
    Ok(Json(TemplateResponse {
        block,
        seed_key_hex: seed_key.to_hex(),
    }))
}

async fn rpc_submit_block(
    State(app): State<Arc<AppState>>,
    Json(block): Json<Block>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let outcome = {
        let mut chain = app.write_chain();
        chain
            .ingest_block(block.clone())
            .map_err(|e| (StatusCode::BAD_REQUEST, e))?
    };
    let hash = block.header.hash();
    match outcome {
        ApplyOutcome::ExtendedTip(_) | ApplyOutcome::Reorged { .. } => {
            let _ = app.net_tx.send(NetCommand::BroadcastBlock(block)).await;
        }
        _ => {}
    }
    Ok(Json(serde_json::json!({
        "accepted": true,
        "hash": hash.to_hex(),
        "outcome": format!("{outcome:?}")
    })))
}

async fn rpc_submit_tx(
    State(app): State<Arc<AppState>>,
    Json(tx): Json<Transaction>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let (txid, is_new) = {
        let mut chain = app.write_chain();
        chain
            .add_to_mempool(tx.clone())
            .map_err(|e| (StatusCode::BAD_REQUEST, e))?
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
    let _ = app.net_tx.send(NetCommand::Dial(addr)).await;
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
    let candidates: Vec<Hash> = req
        .nullifiers
        .iter()
        .filter_map(|s| Hash::from_hex(s).ok())
        .collect();
    let chain = app.read_chain();
    let spent = chain
        .store
        .filter_spent_nullifiers(&candidates)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(spent.into_iter().map(|h| h.to_hex()).collect()))
}

async fn rpc_archival_outputs(
    State(app): State<Arc<AppState>>,
    Query(q): Query<ArchivalQuery>,
) -> Result<Json<Vec<ArchivedStealthRecord>>, (StatusCode, String)> {
    let chain = app.read_chain();
    let from = q.from.unwrap_or(0);
    let to = q.to.unwrap_or(chain.tip_header.height);
    if to < from {
        return Ok(Json(vec![]));
    }
    if to.saturating_sub(from) >= MAX_RPC_ARCHIVAL_RANGE {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("archival query span exceeds max {MAX_RPC_ARCHIVAL_RANGE} blocks per page"),
        ));
    }
    let records = chain
        .store
        .get_archival_outputs(from, to)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(records))
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Write a fresh 256-bit `.rpc_cookie` with strict `0600` permissions (or persist explicit token).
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
    std::fs::write(&cookie_path, &token)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cookie_path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok((token, cookie_path))
}

async fn request_headers_from(app: &Arc<AppState>, peer: PeerId) {
    let (magic, locator) = {
        let chain = app.read_chain();
        (chain.network.magic(), chain.build_block_locator())
    };
    let _ = app
        .net_tx
        .send(NetCommand::SendSyncRequest {
            peer,
            request: SyncRequest::GetHeaders {
                magic,
                locator,
                max_headers: MAX_SYNC_HEADERS,
            },
        })
        .await;
}

async fn penalize_peer(app: &Arc<AppState>, peer: PeerId, penalty: u32, reason: impl Into<String>) {
    let _ = app
        .net_tx
        .send(NetCommand::PenalizePeer {
            peer,
            penalty,
            reason: reason.into(),
        })
        .await;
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

    let chain = ChainState::open(network, mode, &args.data_dir, args.max_reorg_depth)?;
    let (rpc_token, cookie_path) = init_rpc_cookie(&args.data_dir, args.rpc_token)?;
    info!(
        network = ?network,
        mode = ?mode,
        height = chain.tip_header.height,
        max_reorg_depth = args.max_reorg_depth,
        tip = %chain.tip_header.hash(),
        cookie = %cookie_path.display(),
        "Skerv hardened node state loaded (RPC cookie auth active, mode 0600)"
    );

    let bootstrap_peers = args
        .bootstrap
        .iter()
        .filter_map(|s| s.parse().ok())
        .collect();

    let net_cfg = NetConfig {
        network,
        listen_port: p2p_port,
        tor_only: args.tor,
        socks5_proxy: args.proxy,
        bootstrap_peers,
        peers_dat_path: args.data_dir.join("peers.dat"),
    };

    let (net_tx, net_rx) = mpsc::channel::<NetCommand>(512);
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
        net_tx,
        rpc_token,
        allowed_hosts,
        unix_socket_mode,
    });

    let p2p_state = Arc::clone(&app_state);
    tokio::spawn(async move {
        while let Some(evt) = evt_rx.recv().await {
            match evt {
                NetEvent::PeerConnected(peer) => {
                    info!("Peer connected: {peer} — initiating Headers-First IBD sync");
                    request_headers_from(&p2p_state, peer).await;
                }
                NetEvent::PeerDisconnected(peer) => {
                    info!("Peer disconnected: {peer}");
                }
                NetEvent::BlockReceived { peer, block } => {
                    let res = {
                        let mut chain = p2p_state.write_chain();
                        chain.ingest_block(block)
                    };
                    match res {
                        Ok(ApplyOutcome::NeedSync) => {
                            info!("Missing parent for P2P block from {peer}; requesting headers");
                            request_headers_from(&p2p_state, peer).await;
                        }
                        Ok(_) => {}
                        Err(e) => {
                            warn!("Rejected P2P block from {peer}: {e}");
                            penalize_peer(&p2p_state, peer, 50, format!("invalid block: {e}")).await;
                        }
                    }
                }
                NetEvent::TxReceived { peer, tx } => {
                    let res = {
                        let mut chain = p2p_state.write_chain();
                        chain.add_to_mempool(tx)
                    };
                    if let Err(e) = res {
                        warn!("Rejected P2P fluff tx from {peer}: {e}");
                        penalize_peer(&p2p_state, peer, 25, format!("invalid fluff tx: {e}")).await;
                    }
                }
                NetEvent::StemTxReceived { peer, tx } => {
                    // Validate incoming Dandelion++ Stem tx BEFORE forwarding, AND only forward
                    // if newly seen (`is_new == true`) to prevent infinite stem amplification loops!
                    let res = {
                        let mut chain = p2p_state.write_chain();
                        chain.add_to_mempool(tx.clone())
                    };
                    match res {
                        Ok((_, true)) => {
                            let _ = p2p_state
                                .net_tx
                                .send(NetCommand::ForwardValidatedStemTx {
                                    from_peer: peer,
                                    tx,
                                })
                                .await;
                        }
                        Ok((_, false)) => {} // Already known; break any stem cycle cleanly
                        Err(e) => {
                            warn!("Dropped invalid Dandelion++ Stem tx from {peer}: {e}");
                            penalize_peer(&p2p_state, peer, 25, format!("invalid stem tx: {e}"))
                                .await;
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
                                    let mut blocks = Vec::new();
                                    for h in hashes.into_iter().take(MAX_SYNC_BLOCKS_BATCH) {
                                        if let Ok(Some(blk)) = chain.store.get_block(&h) {
                                            blocks.push(blk);
                                        }
                                    }
                                    info!(peer = %peer, count = blocks.len(), "Serving full block batch");
                                    SyncResponse::Blocks(blocks)
                                }
                            }
                            SyncRequest::RelayStemTx { .. }
                            | SyncRequest::RelayStemTxPq { .. } => SyncResponse::StemAck,
                            SyncRequest::PqKeyExchange { .. } => SyncResponse::StemAck,
                            SyncRequest::GetPeers { .. } => SyncResponse::Peers(vec![]),
                        }
                    };
                    let _ = p2p_state
                        .net_tx
                        .send(NetCommand::SendSyncResponse { channel, response })
                        .await;
                }
                NetEvent::SyncResponseReceived { peer, response } => match response {
                    SyncResponse::Headers(headers) => {
                        if headers.is_empty() {
                            continue;
                        }
                        let (magic, needed_hashes, bad_reason) = {
                            let chain = p2p_state.read_chain();
                            let max_target = chain.network.max_target();
                            let mut needed = Vec::new();
                            let mut prev_h: Option<(Hash, u64)> = None;
                            let mut err_msg: Option<String> = None;

                            for hdr in &headers {
                                if hdr.target < MIN_TARGET || hdr.target > max_target {
                                    err_msg = Some("header target out of consensus bounds".into());
                                    needed.clear();
                                    break;
                                }
                                if let Some((expected_prev, prev_height)) = prev_h {
                                    if hdr.prev_hash != expected_prev
                                        || hdr.height != prev_height + 1
                                    {
                                        err_msg = Some("discontinuous sync headers".into());
                                        needed.clear();
                                        break;
                                    }
                                }
                                // Pre-validate RandomX PoW whenever the seed block is locally known
                                let seed_h = derive_seed_height(hdr.height);
                                if let Ok(Some(seed_blk_hash)) =
                                    chain.store.get_hash_by_height(seed_h)
                                {
                                    let seed_key = derive_seed_key(chain.network, &seed_blk_hash);
                                    if !chain.pow.verify_header(hdr, seed_key) {
                                        err_msg = Some(format!(
                                            "sync header at height {} failed RandomX PoW",
                                            hdr.height
                                        ));
                                        needed.clear();
                                        break;
                                    }
                                }
                                let hash = hdr.hash();
                                prev_h = Some((hash, hdr.height));
                                if chain.store.get_block(&hash).ok().flatten().is_none() {
                                    needed.push(hash);
                                }
                                if needed.len() >= MAX_SYNC_BLOCKS_BATCH {
                                    break;
                                }
                            }
                            (chain.network.magic(), needed, err_msg)
                        };
                        if let Some(reason) = bad_reason {
                            warn!("Peer {peer} sent invalid headers: {reason}");
                            penalize_peer(&p2p_state, peer, 50, reason).await;
                            continue;
                        }
                        if !needed_hashes.is_empty() {
                            info!(
                                peer = %peer,
                                count = needed_hashes.len(),
                                "Headers-First PoW verified; requesting full blocks"
                            );
                            let _ = p2p_state
                                .net_tx
                                .send(NetCommand::SendSyncRequest {
                                    peer,
                                    request: SyncRequest::GetBlocks {
                                        magic,
                                        hashes: needed_hashes,
                                    },
                                })
                                .await;
                        }
                    }
                    SyncResponse::Blocks(blocks) => {
                        if blocks.is_empty() {
                            continue;
                        }
                        let count = blocks.len();
                        let mut applied_any = false;
                        let mut rejected_err: Option<String> = None;
                        {
                            let mut chain = p2p_state.write_chain();
                            for blk in blocks {
                                match chain.ingest_block(blk) {
                                    Ok(
                                        ApplyOutcome::ExtendedTip(_)
                                        | ApplyOutcome::Reorged { .. }
                                        | ApplyOutcome::StoredSideBlock(_),
                                    ) => {
                                        applied_any = true;
                                    }
                                    Ok(_) => {}
                                    Err(e) => {
                                        rejected_err = Some(e);
                                        break;
                                    }
                                }
                            }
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
        .layer(DefaultBodyLimit::max(MAX_WIRE_MESSAGE_SIZE))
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
