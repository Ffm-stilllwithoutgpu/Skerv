//! `redb`-backed persistent blockchain storage:
//! - `Pruned` mode: O(1)-RAM Depth-31 frontier + disk-indexed nullifier B-tree +
//!   headers + last 2,048 full blocks.
//! - `Archival` mode (default): retains full unpruned blocks plus historical
//!   ML-KEM-1024 ciphertexts and 1-byte view tags for wallet recovery.
//! - `NULLIFIERS_TABLE`: disk-indexed B-tree (`nullifier[40] -> block_height`) with zero false
//!   positives.
//! - `BLOCK_NULLIFIERS_TABLE`: tracks nullifiers spent at each canonical height for atomic
//!   reorganization rollback.

use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use skerv_core::{
    Block, BlockHeader, FeeRingBuffer, Hash, NodeMode, StealthOutputData, ZkDigest,
    PRUNED_RETAIN_BLOCKS, U256,
};
use skerv_crypto::MutatorSet;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use thiserror::Error;

const HEADERS_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("headers");
const HEIGHT_INDEX_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("height_index");
const BLOCKS_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("blocks");
const STATE_SNAPSHOTS_TABLE: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("state_snapshots");
const ARCHIVAL_OUTPUTS_TABLE: TableDefinition<u64, &[u8]> =
    TableDefinition::new("archival_outputs");
/// Disk-indexed Nullifier B-tree (`40-byte nullifier -> height`). O(log N) lookup, 0% false positives.
const NULLIFIERS_TABLE: TableDefinition<&[u8], u64> = TableDefinition::new("nullifiers");
/// Canonical height -> serialized `Vec<ZkDigest>` of nullifiers spent in that block (for atomic reorg undo).
const BLOCK_NULLIFIERS_TABLE: TableDefinition<u64, &[u8]> =
    TableDefinition::new("block_nullifiers");
/// Bounded side-chain block index (`block_hash -> height`) for anti-disk-spam eviction.
const SIDE_BLOCKS_TABLE: TableDefinition<&[u8], u64> = TableDefinition::new("side_blocks");
const META_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");

/// Hard upper bound on non-canonical side blocks retained on disk (matches `DEFAULT_MAX_REORG_DEPTH`).
pub const MAX_STORED_SIDE_BLOCKS: usize = 2_048;

/// Persistent `redb` schema version stored in `META_TABLE["schema_version"]` for safe future compatibility.
pub const DB_SCHEMA_VERSION: u32 = 3;

fn encode_node_mode(mode: NodeMode) -> u8 {
    match mode {
        NodeMode::Pruned => 0,
        NodeMode::Archival => 1,
        NodeMode::Miner => 2,
    }
}

fn decode_node_mode(b: u8) -> Option<NodeMode> {
    match b {
        0 => Some(NodeMode::Pruned),
        1 => Some(NodeMode::Archival),
        2 => Some(NodeMode::Miner),
        _ => None,
    }
}

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("database error: {0}")]
    Db(String),
    #[error("serialization error: {0}")]
    Codec(String),
}

/// Compact consensus state snapshot per block hash (~2 KB).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateSnapshot {
    pub mutator_set: MutatorSet,
    pub fee_ring: FeeRingBuffer,
}

/// Compact record retained indefinitely by Archival nodes for seed-phrase wallet recovery
/// even after historical STARK proofs have been pruned.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchivedStealthRecord {
    pub block_height: u64,
    pub aocl_leaf_index: u64,
    pub output: StealthOutputData,
}

pub struct ChainStore {
    db: Database,
    mode: NodeMode,
}

impl ChainStore {
    pub fn open<P: AsRef<Path>>(path: P, mode: NodeMode) -> Result<Self, StorageError> {
        let db = Database::create(path).map_err(|e| StorageError::Db(e.to_string()))?;
        let write_txn = db
            .begin_write()
            .map_err(|e| StorageError::Db(e.to_string()))?;
        {
            write_txn
                .open_table(HEADERS_TABLE)
                .map_err(|e| StorageError::Db(e.to_string()))?;
            write_txn
                .open_table(HEIGHT_INDEX_TABLE)
                .map_err(|e| StorageError::Db(e.to_string()))?;
            write_txn
                .open_table(BLOCKS_TABLE)
                .map_err(|e| StorageError::Db(e.to_string()))?;
            write_txn
                .open_table(STATE_SNAPSHOTS_TABLE)
                .map_err(|e| StorageError::Db(e.to_string()))?;
            write_txn
                .open_table(ARCHIVAL_OUTPUTS_TABLE)
                .map_err(|e| StorageError::Db(e.to_string()))?;
            write_txn
                .open_table(NULLIFIERS_TABLE)
                .map_err(|e| StorageError::Db(e.to_string()))?;
            write_txn
                .open_table(BLOCK_NULLIFIERS_TABLE)
                .map_err(|e| StorageError::Db(e.to_string()))?;
            write_txn
                .open_table(SIDE_BLOCKS_TABLE)
                .map_err(|e| StorageError::Db(e.to_string()))?;
            let mut meta = write_txn
                .open_table(META_TABLE)
                .map_err(|e| StorageError::Db(e.to_string()))?;
            let existing_schema = meta
                .get("schema_version")
                .map_err(|e| StorageError::Db(e.to_string()))?
                .map(|g| g.value().to_vec());
            match existing_schema {
                Some(bytes) => {
                    let arr: [u8; 4] = bytes.as_slice().try_into().map_err(|_| {
                        StorageError::Db("corrupted database schema_version metadata".into())
                    })?;
                    let found = u32::from_le_bytes(arr);
                    if found != DB_SCHEMA_VERSION {
                        return Err(StorageError::Db(format!(
                            "incompatible database schema version {found} (expected {DB_SCHEMA_VERSION})"
                        )));
                    }
                }
                None => {
                    let v_bytes = DB_SCHEMA_VERSION.to_le_bytes();
                    meta.insert("schema_version", v_bytes.as_slice())
                        .map_err(|e| StorageError::Db(e.to_string()))?;
                }
            }
            let existing_mode = meta
                .get("node_mode")
                .map_err(|e| StorageError::Db(e.to_string()))?
                .and_then(|g| g.value().first().copied().and_then(decode_node_mode));
            match existing_mode {
                Some(prev) if prev != NodeMode::Archival && mode == NodeMode::Archival => {
                    return Err(StorageError::Db(
                        "cannot switch a previously pruned/miner database to archival mode without resyncing from genesis".into(),
                    ));
                }
                _ => {
                    let m_byte = [encode_node_mode(mode)];
                    meta.insert("node_mode", m_byte.as_slice())
                        .map_err(|e| StorageError::Db(e.to_string()))?;
                }
            }
        }
        write_txn
            .commit()
            .map_err(|e| StorageError::Db(e.to_string()))?;
        Ok(Self { db, mode })
    }

    pub fn mode(&self) -> NodeMode {
        self.mode
    }

    pub fn schema_version(&self) -> Result<u32, StorageError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| StorageError::Db(e.to_string()))?;
        let meta = read_txn
            .open_table(META_TABLE)
            .map_err(|e| StorageError::Db(e.to_string()))?;
        match meta
            .get("schema_version")
            .map_err(|e| StorageError::Db(e.to_string()))?
        {
            Some(g) => {
                let arr: [u8; 4] = g
                    .value()
                    .try_into()
                    .map_err(|_| StorageError::Codec("corrupted schema_version length".into()))?;
                Ok(u32::from_le_bytes(arr))
            }
            None => Err(StorageError::Db("missing schema_version metadata".into())),
        }
    }

    /// O(log N) disk-indexed nullifier lookup.
    pub fn is_nullifier_spent(&self, nullifier: &ZkDigest) -> Result<bool, StorageError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| StorageError::Db(e.to_string()))?;
        let tbl = read_txn
            .open_table(NULLIFIERS_TABLE)
            .map_err(|e| StorageError::Db(e.to_string()))?;
        let nf_bytes = nullifier.to_bytes();
        Ok(tbl
            .get(nf_bytes.as_slice())
            .map_err(|e| StorageError::Db(e.to_string()))?
            .is_some())
    }

    /// Check whether a nullifier was spent at or before `max_height` (used during reorg
    /// validation against an ancestor height).
    pub fn is_nullifier_spent_at_or_before(
        &self,
        nullifier: &ZkDigest,
        max_height: u64,
    ) -> Result<bool, StorageError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| StorageError::Db(e.to_string()))?;
        let tbl = read_txn
            .open_table(NULLIFIERS_TABLE)
            .map_err(|e| StorageError::Db(e.to_string()))?;
        let nf_bytes = nullifier.to_bytes();
        match tbl
            .get(nf_bytes.as_slice())
            .map_err(|e| StorageError::Db(e.to_string()))?
        {
            Some(g) => Ok(g.value() <= max_height),
            None => Ok(false),
        }
    }

    /// Persist a validated canonical block, its nullifiers, state snapshot, archival stealth
    /// records (in Archival mode), and updated tip consensus state, then run pruning if needed.
    pub fn put_block(
        &self,
        block: &Block,
        archived_outputs: &[ArchivedStealthRecord],
        mutator_set: &MutatorSet,
        fee_ring: &FeeRingBuffer,
    ) -> Result<(), StorageError> {
        let hash = block.header.hash();
        let height = block.header.height;

        let hdr_bytes = encode(block.header.clone())?;
        let blk_bytes = encode(block)?;
        let ms_bytes = encode(mutator_set)?;
        let fee_bytes = encode(fee_ring)?;
        let snap_bytes = encode(&StateSnapshot {
            mutator_set: mutator_set.clone(),
            fee_ring: fee_ring.clone(),
        })?;
        let tip_bytes = height.to_le_bytes();

        let block_nfs: Vec<ZkDigest> = block
            .transactions
            .iter()
            .flat_map(|tx| tx.inputs.iter().map(|i| i.removal_record.nullifier_commitment))
            .collect();
        let blk_nf_bytes = encode(&block_nfs)?;

        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| StorageError::Db(e.to_string()))?;
        {
            let mut headers = write_txn
                .open_table(HEADERS_TABLE)
                .map_err(|e| StorageError::Db(e.to_string()))?;
            headers
                .insert(hash.as_bytes().as_slice(), hdr_bytes.as_slice())
                .map_err(|e| StorageError::Db(e.to_string()))?;

            let mut height_idx = write_txn
                .open_table(HEIGHT_INDEX_TABLE)
                .map_err(|e| StorageError::Db(e.to_string()))?;
            height_idx
                .insert(height, hash.as_bytes().as_slice())
                .map_err(|e| StorageError::Db(e.to_string()))?;

            let mut blocks = write_txn
                .open_table(BLOCKS_TABLE)
                .map_err(|e| StorageError::Db(e.to_string()))?;
            blocks
                .insert(hash.as_bytes().as_slice(), blk_bytes.as_slice())
                .map_err(|e| StorageError::Db(e.to_string()))?;

            let mut snaps = write_txn
                .open_table(STATE_SNAPSHOTS_TABLE)
                .map_err(|e| StorageError::Db(e.to_string()))?;
            snaps
                .insert(hash.as_bytes().as_slice(), snap_bytes.as_slice())
                .map_err(|e| StorageError::Db(e.to_string()))?;

            let mut nf_tbl = write_txn
                .open_table(NULLIFIERS_TABLE)
                .map_err(|e| StorageError::Db(e.to_string()))?;
            for nf in &block_nfs {
                let nf_bytes = nf.to_bytes();
                nf_tbl
                    .insert(nf_bytes.as_slice(), height)
                    .map_err(|e| StorageError::Db(e.to_string()))?;
            }

            let mut blk_nf_tbl = write_txn
                .open_table(BLOCK_NULLIFIERS_TABLE)
                .map_err(|e| StorageError::Db(e.to_string()))?;
            if block_nfs.is_empty() {
                let _ = blk_nf_tbl.remove(height);
            } else {
                blk_nf_tbl
                    .insert(height, blk_nf_bytes.as_slice())
                    .map_err(|e| StorageError::Db(e.to_string()))?;
            }

            if self.mode == NodeMode::Archival {
                let mut arch_tbl = write_txn
                    .open_table(ARCHIVAL_OUTPUTS_TABLE)
                    .map_err(|e| StorageError::Db(e.to_string()))?;
                if archived_outputs.is_empty() {
                    let _ = arch_tbl.remove(height);
                } else {
                    let arch_bytes = encode(archived_outputs)?;
                    arch_tbl
                        .insert(height, arch_bytes.as_slice())
                        .map_err(|e| StorageError::Db(e.to_string()))?;
                }
            }

            let mut meta = write_txn
                .open_table(META_TABLE)
                .map_err(|e| StorageError::Db(e.to_string()))?;
            meta.insert("tip_height", tip_bytes.as_slice())
                .map_err(|e| StorageError::Db(e.to_string()))?;
            meta.insert("mutator_set", ms_bytes.as_slice())
                .map_err(|e| StorageError::Db(e.to_string()))?;
            meta.insert("fee_ring", fee_bytes.as_slice())
                .map_err(|e| StorageError::Db(e.to_string()))?;

            // Remove from side-blocks table if previously stored as a side block
            let mut side_tbl = write_txn
                .open_table(SIDE_BLOCKS_TABLE)
                .map_err(|e| StorageError::Db(e.to_string()))?;
            let _ = side_tbl.remove(hash.as_bytes().as_slice());

            // Atomic watermark-based pruning inside the same write transaction.
            // Keep snapshot at `height - PRUNED_RETAIN_BLOCKS` inclusive so a full depth-2048
            // reorganization always has its common ancestor snapshot available.
            if height > PRUNED_RETAIN_BLOCKS + 1 {
                let target_prune = height - PRUNED_RETAIN_BLOCKS - 1;
                let last_pruned = meta
                    .get("last_pruned_height")
                    .map_err(|e| StorageError::Db(e.to_string()))?
                    .and_then(|g| g.value().try_into().ok().map(u64::from_le_bytes))
                    .unwrap_or(0);
                for ph in (last_pruned + 1)..=target_prune {
                    let ph_hash_opt: Option<[u8; 32]> = height_idx
                        .get(ph)
                        .map_err(|e| StorageError::Db(e.to_string()))?
                        .and_then(|g| g.value().try_into().ok());
                    if let Some(ph_hash) = ph_hash_opt {
                        if self.mode != NodeMode::Archival {
                            let _ = blocks.remove(ph_hash.as_slice());
                        }
                        let _ = snaps.remove(ph_hash.as_slice());
                    }
                    let _ = blk_nf_tbl.remove(ph);
                }
                if target_prune > last_pruned {
                    let p_bytes = target_prune.to_le_bytes();
                    meta.insert("last_pruned_height", p_bytes.as_slice())
                        .map_err(|e| StorageError::Db(e.to_string()))?;
                }
            }

            // Evict dead side blocks older than tip - PRUNED_RETAIN_BLOCKS (guard against canonical hashes!)
            let min_side_h = height.saturating_sub(PRUNED_RETAIN_BLOCKS);
            let mut stale_sides: Vec<([u8; 32], u64)> = Vec::new();
            for item in side_tbl.iter().map_err(|e| StorageError::Db(e.to_string()))? {
                let (k, v) = item.map_err(|e| StorageError::Db(e.to_string()))?;
                if v.value() < min_side_h {
                    if let Ok(arr) = k.value().try_into() {
                        stale_sides.push((arr, v.value()));
                    }
                }
            }
            for (sh, sh_height) in stale_sides {
                let _ = side_tbl.remove(sh.as_slice());
                let is_canonical = height_idx
                    .get(sh_height)
                    .map_err(|e| StorageError::Db(e.to_string()))?
                    .map(|g| g.value() == sh.as_slice())
                    .unwrap_or(false);
                if !is_canonical {
                    let _ = headers.remove(sh.as_slice());
                    let _ = blocks.remove(sh.as_slice());
                    let _ = snaps.remove(sh.as_slice());
                }
            }
        }
        write_txn
            .commit()
            .map_err(|e| StorageError::Db(e.to_string()))?;

        Ok(())
    }

    pub fn put_side_block(&self, block: &Block) -> Result<(), StorageError> {
        let hash = block.header.hash();
        let height = block.header.height;
        let hdr_bytes = encode(&block.header)?;
        let blk_bytes = encode(block)?;

        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| StorageError::Db(e.to_string()))?;
        {
            let mut headers = write_txn
                .open_table(HEADERS_TABLE)
                .map_err(|e| StorageError::Db(e.to_string()))?;
            let height_idx = write_txn
                .open_table(HEIGHT_INDEX_TABLE)
                .map_err(|e| StorageError::Db(e.to_string()))?;
            let mut blocks = write_txn
                .open_table(BLOCKS_TABLE)
                .map_err(|e| StorageError::Db(e.to_string()))?;
            let mut side_tbl = write_txn
                .open_table(SIDE_BLOCKS_TABLE)
                .map_err(|e| StorageError::Db(e.to_string()))?;

            // Cap stored side blocks to limit disk growth while protecting the full ancestor
            // chain of the highest-work competing fork so deep reorgs up to 2,048 blocks succeed.
            let mut existing: Vec<([u8; 32], u64, U256)> = Vec::new();
            let mut parent_map: HashMap<[u8; 32], [u8; 32]> = HashMap::new();
            let mut referenced_parents: HashSet<[u8; 32]> = HashSet::new();
            referenced_parents.insert(block.header.prev_hash.0);
            parent_map.insert(hash.0, block.header.prev_hash.0);
            let mut best_tip_hash = hash.0;
            let mut best_tip_work = block.header.cumulative_work;

            for item in side_tbl.iter().map_err(|e| StorageError::Db(e.to_string()))? {
                let (k, v) = item.map_err(|e| StorageError::Db(e.to_string()))?;
                if let Ok(arr) = <[u8; 32]>::try_from(k.value()) {
                    let work = headers
                        .get(arr.as_slice())
                        .map_err(|e| StorageError::Db(e.to_string()))?
                        .and_then(|g| decode::<BlockHeader>(g.value()).ok())
                        .map(|hdr| {
                            referenced_parents.insert(hdr.prev_hash.0);
                            parent_map.insert(arr, hdr.prev_hash.0);
                            hdr.cumulative_work
                        })
                        .unwrap_or(U256::ZERO);
                    if work > best_tip_work {
                        best_tip_work = work;
                        best_tip_hash = arr;
                    }
                    existing.push((arr, v.value(), work));
                }
            }
            if existing.len() >= MAX_STORED_SIDE_BLOCKS {
                let mut best_branch: HashSet<[u8; 32]> = HashSet::new();
                let mut cur = best_tip_hash;
                for _ in 0..=MAX_STORED_SIDE_BLOCKS {
                    if !best_branch.insert(cur) {
                        break;
                    }
                    if let Some(&prev) = parent_map.get(&cur) {
                        cur = prev;
                    } else {
                        break;
                    }
                }
                // Evict non-best-branch leaves with lowest cumulative work first.
                existing.sort_by_key(|(h, height, work)| {
                    (
                        best_branch.contains(h),
                        referenced_parents.contains(h),
                        *work,
                        *height,
                    )
                });
                let to_evict = existing.len() + 1 - MAX_STORED_SIDE_BLOCKS;
                for (ev_hash, ev_height, _) in existing.into_iter().take(to_evict) {
                    let _ = side_tbl.remove(ev_hash.as_slice());
                    let is_canonical = height_idx
                        .get(ev_height)
                        .map_err(|e| StorageError::Db(e.to_string()))?
                        .map(|g| g.value() == ev_hash.as_slice())
                        .unwrap_or(false);
                    if !is_canonical {
                        let _ = headers.remove(ev_hash.as_slice());
                        let _ = blocks.remove(ev_hash.as_slice());
                    }
                }
            }

            headers
                .insert(hash.as_bytes().as_slice(), hdr_bytes.as_slice())
                .map_err(|e| StorageError::Db(e.to_string()))?;
            blocks
                .insert(hash.as_bytes().as_slice(), blk_bytes.as_slice())
                .map_err(|e| StorageError::Db(e.to_string()))?;
            side_tbl
                .insert(hash.as_bytes().as_slice(), height)
                .map_err(|e| StorageError::Db(e.to_string()))?;
        }
        write_txn
            .commit()
            .map_err(|e| StorageError::Db(e.to_string()))?;
        Ok(())
    }

    /// Atomically commit a validated chain reorganization inside a single `redb` write transaction,
    /// cleanly rolling back orphaned nullifiers and inserting the winning fork's nullifiers!
    pub fn commit_reorg(
        &self,
        ancestor_height: u64,
        old_tip_height: u64,
        branch_blocks: &[Block],
        snapshots: &[StateSnapshot],
        archived_per_block: &[Vec<ArchivedStealthRecord>],
    ) -> Result<(), StorageError> {
        if branch_blocks.is_empty()
            || branch_blocks.len() != snapshots.len()
            || branch_blocks.len() != archived_per_block.len()
        {
            return Err(StorageError::Codec("mismatched reorg batch lengths".into()));
        }

        let new_tip = branch_blocks.last().unwrap();
        let new_tip_height = new_tip.header.height;
        let final_snap = snapshots.last().unwrap();

        let ms_bytes = encode(&final_snap.mutator_set)?;
        let fee_bytes = encode(&final_snap.fee_ring)?;
        let tip_bytes = new_tip_height.to_le_bytes();

        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| StorageError::Db(e.to_string()))?;
        {
            let mut headers = write_txn
                .open_table(HEADERS_TABLE)
                .map_err(|e| StorageError::Db(e.to_string()))?;
            let mut height_idx = write_txn
                .open_table(HEIGHT_INDEX_TABLE)
                .map_err(|e| StorageError::Db(e.to_string()))?;
            let mut blocks = write_txn
                .open_table(BLOCKS_TABLE)
                .map_err(|e| StorageError::Db(e.to_string()))?;
            let mut snaps = write_txn
                .open_table(STATE_SNAPSHOTS_TABLE)
                .map_err(|e| StorageError::Db(e.to_string()))?;
            let mut arch_tbl = write_txn
                .open_table(ARCHIVAL_OUTPUTS_TABLE)
                .map_err(|e| StorageError::Db(e.to_string()))?;
            let mut nf_tbl = write_txn
                .open_table(NULLIFIERS_TABLE)
                .map_err(|e| StorageError::Db(e.to_string()))?;
            let mut blk_nf_tbl = write_txn
                .open_table(BLOCK_NULLIFIERS_TABLE)
                .map_err(|e| StorageError::Db(e.to_string()))?;
            let mut meta = write_txn
                .open_table(META_TABLE)
                .map_err(|e| StorageError::Db(e.to_string()))?;

            let mut side_tbl = write_txn
                .open_table(SIDE_BLOCKS_TABLE)
                .map_err(|e| StorageError::Db(e.to_string()))?;

            // 1. Roll back nullifiers, snapshots, and archival records for orphaned canonical blocks
            // and move orphaned block hashes into SIDE_BLOCKS_TABLE so stale eviction cleans them up.
            let mut orphaned_hashes: Vec<([u8; 32], u64)> = Vec::new();
            for orphan_h in (ancestor_height + 1)..=old_tip_height {
                if let Some(old_h) = height_idx
                    .get(orphan_h)
                    .map_err(|e| StorageError::Db(e.to_string()))?
                    .and_then(|g| <[u8; 32]>::try_from(g.value()).ok())
                {
                    orphaned_hashes.push((old_h, orphan_h));
                }
                let maybe_bytes = blk_nf_tbl
                    .remove(orphan_h)
                    .map_err(|e| StorageError::Db(e.to_string()))?
                    .map(|g| g.value().to_vec());
                if let Some(bytes) = maybe_bytes {
                    let orphan_nfs: Vec<ZkDigest> = decode(&bytes)?;
                    for nf in orphan_nfs {
                        let nf_bytes = nf.to_bytes();
                        let _ = nf_tbl.remove(nf_bytes.as_slice());
                    }
                }
                let _ = arch_tbl.remove(orphan_h);
            }
            for (old_h, orphan_h) in orphaned_hashes {
                let _ = snaps.remove(old_h.as_slice());
                let _ = side_tbl.insert(old_h.as_slice(), orphan_h);
            }

            // 2. Remove stale heights if the heavier fork has fewer blocks than the old tip
            if old_tip_height > new_tip_height {
                for stale_h in (new_tip_height + 1)..=old_tip_height {
                    let _ = height_idx.remove(stale_h);
                }
            }

            // 3. Apply all blocks, snapshots, nullifiers, and archival records of the winning fork
            for ((block, snap), archived) in branch_blocks
                .iter()
                .zip(snapshots.iter())
                .zip(archived_per_block.iter())
            {
                let hash = block.header.hash();
                let h = block.header.height;
                let hdr_bytes = encode(&block.header)?;
                let blk_bytes = encode(block)?;
                let snap_bytes = encode(snap)?;

                // Remove promoted canonical blocks from SIDE_BLOCKS_TABLE so they can NEVER be evicted!
                let _ = side_tbl.remove(hash.as_bytes().as_slice());

                let block_nfs: Vec<ZkDigest> = block
                    .transactions
                    .iter()
                    .flat_map(|tx| tx.inputs.iter().map(|i| i.removal_record.nullifier_commitment))
                    .collect();

                headers
                    .insert(hash.as_bytes().as_slice(), hdr_bytes.as_slice())
                    .map_err(|e| StorageError::Db(e.to_string()))?;
                height_idx
                    .insert(h, hash.as_bytes().as_slice())
                    .map_err(|e| StorageError::Db(e.to_string()))?;
                blocks
                    .insert(hash.as_bytes().as_slice(), blk_bytes.as_slice())
                    .map_err(|e| StorageError::Db(e.to_string()))?;
                snaps
                    .insert(hash.as_bytes().as_slice(), snap_bytes.as_slice())
                    .map_err(|e| StorageError::Db(e.to_string()))?;

                for nf in &block_nfs {
                    let nf_bytes = nf.to_bytes();
                    nf_tbl
                        .insert(nf_bytes.as_slice(), h)
                        .map_err(|e| StorageError::Db(e.to_string()))?;
                }
                if !block_nfs.is_empty() {
                    let blk_nf_bytes = encode(&block_nfs)?;
                    blk_nf_tbl
                        .insert(h, blk_nf_bytes.as_slice())
                        .map_err(|e| StorageError::Db(e.to_string()))?;
                }

                if self.mode == NodeMode::Archival {
                    if archived.is_empty() {
                        let _ = arch_tbl.remove(h);
                    } else {
                        let arch_bytes = encode(archived)?;
                        arch_tbl
                            .insert(h, arch_bytes.as_slice())
                            .map_err(|e| StorageError::Db(e.to_string()))?;
                    }
                }
            }

            meta.insert("tip_height", tip_bytes.as_slice())
                .map_err(|e| StorageError::Db(e.to_string()))?;
            meta.insert("mutator_set", ms_bytes.as_slice())
                .map_err(|e| StorageError::Db(e.to_string()))?;
            meta.insert("fee_ring", fee_bytes.as_slice())
                .map_err(|e| StorageError::Db(e.to_string()))?;

            // Run atomic watermark pruning after reorg as well so disk stays bounded
            if new_tip_height > PRUNED_RETAIN_BLOCKS + 1 {
                let target_prune = new_tip_height - PRUNED_RETAIN_BLOCKS - 1;
                let last_pruned = meta
                    .get("last_pruned_height")
                    .map_err(|e| StorageError::Db(e.to_string()))?
                    .and_then(|g| g.value().try_into().ok().map(u64::from_le_bytes))
                    .unwrap_or(0);
                for ph in (last_pruned + 1)..=target_prune {
                    let ph_hash_opt: Option<[u8; 32]> = height_idx
                        .get(ph)
                        .map_err(|e| StorageError::Db(e.to_string()))?
                        .and_then(|g| g.value().try_into().ok());
                    if let Some(ph_hash) = ph_hash_opt {
                        if self.mode != NodeMode::Archival {
                            let _ = blocks.remove(ph_hash.as_slice());
                        }
                        let _ = snaps.remove(ph_hash.as_slice());
                    }
                    let _ = blk_nf_tbl.remove(ph);
                }
                if target_prune > last_pruned {
                    let p_bytes = target_prune.to_le_bytes();
                    meta.insert("last_pruned_height", p_bytes.as_slice())
                        .map_err(|e| StorageError::Db(e.to_string()))?;
                }
            }
        }
        write_txn
            .commit()
            .map_err(|e| StorageError::Db(e.to_string()))?;
        Ok(())
    }

    pub fn prune_block_stark_proofs(&self, height: u64) -> Result<(), StorageError> {
        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| StorageError::Db(e.to_string()))?;
        {
            let height_idx = write_txn
                .open_table(HEIGHT_INDEX_TABLE)
                .map_err(|e| StorageError::Db(e.to_string()))?;
            let hash_opt: Option<[u8; 32]> = height_idx
                .get(height)
                .map_err(|e| StorageError::Db(e.to_string()))?
                .and_then(|g| g.value().try_into().ok());
            let Some(hash_bytes) = hash_opt else {
                return Ok(());
            };
            let mut blocks = write_txn
                .open_table(BLOCKS_TABLE)
                .map_err(|e| StorageError::Db(e.to_string()))?;
            match self.mode {
                NodeMode::Archival => {
                    let blk_opt = blocks
                        .get(hash_bytes.as_slice())
                        .map_err(|e| StorageError::Db(e.to_string()))?
                        .map(|g| decode::<Block>(g.value()))
                        .transpose()?;
                    if let Some(block) = blk_opt {
                        let pruned = block.pruned_for_archive();
                        let bytes = encode(&pruned)?;
                        blocks
                            .insert(hash_bytes.as_slice(), bytes.as_slice())
                            .map_err(|e| StorageError::Db(e.to_string()))?;
                    }
                }
                NodeMode::Pruned | NodeMode::Miner => {
                    let _ = blocks.remove(hash_bytes.as_slice());
                }
            }

            let mut snaps = write_txn
                .open_table(STATE_SNAPSHOTS_TABLE)
                .map_err(|e| StorageError::Db(e.to_string()))?;
            let _ = snaps.remove(hash_bytes.as_slice());

            let mut blk_nf_tbl = write_txn
                .open_table(BLOCK_NULLIFIERS_TABLE)
                .map_err(|e| StorageError::Db(e.to_string()))?;
            let _ = blk_nf_tbl.remove(height);
        }
        write_txn
            .commit()
            .map_err(|e| StorageError::Db(e.to_string()))?;
        Ok(())
    }

    pub fn get_state_snapshot(&self, hash: &Hash) -> Result<Option<StateSnapshot>, StorageError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| StorageError::Db(e.to_string()))?;
        let tbl = read_txn
            .open_table(STATE_SNAPSHOTS_TABLE)
            .map_err(|e| StorageError::Db(e.to_string()))?;
        match tbl
            .get(hash.as_bytes().as_slice())
            .map_err(|e| StorageError::Db(e.to_string()))?
        {
            Some(g) => Ok(Some(decode(g.value())?)),
            None => Ok(None),
        }
    }

    pub fn get_tip_height(&self) -> Result<Option<u64>, StorageError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| StorageError::Db(e.to_string()))?;
        let meta = read_txn
            .open_table(META_TABLE)
            .map_err(|e| StorageError::Db(e.to_string()))?;
        match meta
            .get("tip_height")
            .map_err(|e| StorageError::Db(e.to_string()))?
        {
            Some(g) => {
                let arr: [u8; 8] = g
                    .value()
                    .try_into()
                    .map_err(|_| StorageError::Codec("corrupted tip_height length".into()))?;
                Ok(Some(u64::from_le_bytes(arr)))
            }
            None => Ok(None),
        }
    }

    pub fn get_mutator_set(&self) -> Result<Option<MutatorSet>, StorageError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| StorageError::Db(e.to_string()))?;
        let meta = read_txn
            .open_table(META_TABLE)
            .map_err(|e| StorageError::Db(e.to_string()))?;
        match meta
            .get("mutator_set")
            .map_err(|e| StorageError::Db(e.to_string()))?
        {
            Some(g) => Ok(Some(decode(g.value())?)),
            None => Ok(None),
        }
    }

    pub fn get_fee_ring(&self) -> Result<Option<FeeRingBuffer>, StorageError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| StorageError::Db(e.to_string()))?;
        let meta = read_txn
            .open_table(META_TABLE)
            .map_err(|e| StorageError::Db(e.to_string()))?;
        match meta
            .get("fee_ring")
            .map_err(|e| StorageError::Db(e.to_string()))?
        {
            Some(g) => Ok(Some(decode(g.value())?)),
            None => Ok(None),
        }
    }

    pub fn get_hash_by_height(&self, height: u64) -> Result<Option<Hash>, StorageError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| StorageError::Db(e.to_string()))?;
        let tbl = read_txn
            .open_table(HEIGHT_INDEX_TABLE)
            .map_err(|e| StorageError::Db(e.to_string()))?;
        match tbl
            .get(height)
            .map_err(|e| StorageError::Db(e.to_string()))?
        {
            Some(g) => {
                let arr: [u8; 32] = g
                    .value()
                    .try_into()
                    .map_err(|_| StorageError::Codec("corrupted hash length in height index".into()))?;
                Ok(Some(Hash(arr)))
            }
            None => Ok(None),
        }
    }

    pub fn get_header(&self, hash: &Hash) -> Result<Option<BlockHeader>, StorageError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| StorageError::Db(e.to_string()))?;
        let tbl = read_txn
            .open_table(HEADERS_TABLE)
            .map_err(|e| StorageError::Db(e.to_string()))?;
        match tbl
            .get(hash.as_bytes().as_slice())
            .map_err(|e| StorageError::Db(e.to_string()))?
        {
            Some(g) => Ok(Some(decode(g.value())?)),
            None => Ok(None),
        }
    }

    pub fn get_block(&self, hash: &Hash) -> Result<Option<Block>, StorageError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| StorageError::Db(e.to_string()))?;
        let tbl = read_txn
            .open_table(BLOCKS_TABLE)
            .map_err(|e| StorageError::Db(e.to_string()))?;
        match tbl
            .get(hash.as_bytes().as_slice())
            .map_err(|e| StorageError::Db(e.to_string()))?
        {
            Some(g) => Ok(Some(decode(g.value())?)),
            None => Ok(None),
        }
    }

    pub fn get_block_by_height(&self, height: u64) -> Result<Option<Block>, StorageError> {
        let Some(hash) = self.get_hash_by_height(height)? else {
            return Ok(None);
        };
        self.get_block(&hash)
    }

    /// Fetch archival stealth outputs across `[from_height ..= to_height]` with a hard record cap
    /// to prevent RPC memory exhaustion on dense full-block ranges.
    pub fn get_archival_outputs_capped(
        &self,
        from_height: u64,
        to_height: u64,
        max_records: usize,
    ) -> Result<(Vec<ArchivedStealthRecord>, u64), StorageError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| StorageError::Db(e.to_string()))?;
        let tbl = read_txn
            .open_table(ARCHIVAL_OUTPUTS_TABLE)
            .map_err(|e| StorageError::Db(e.to_string()))?;
        let mut results = Vec::new();
        let mut last_included_height = from_height.saturating_sub(1);
        for item in tbl
            .range(from_height..=to_height)
            .map_err(|e| StorageError::Db(e.to_string()))?
        {
            let (h_guard, val) = item.map_err(|e| StorageError::Db(e.to_string()))?;
            let h = h_guard.value();
            let batch: Vec<ArchivedStealthRecord> = decode(val.value())?;
            if !results.is_empty() && results.len() + batch.len() > max_records {
                return Ok((results, last_included_height));
            }
            results.extend(batch);
            last_included_height = h;
        }
        Ok((results, to_height))
    }

    /// Fetch archival stealth outputs across `[from_height ..= to_height]`.
    pub fn get_archival_outputs(
        &self,
        from_height: u64,
        to_height: u64,
    ) -> Result<Vec<ArchivedStealthRecord>, StorageError> {
        let (res, _) = self.get_archival_outputs_capped(from_height, to_height, usize::MAX)?;
        Ok(res)
    }

    /// Check a batch of candidate nullifiers locally against the disk-indexed B-tree.
    pub fn filter_spent_nullifiers(
        &self,
        candidates: &[ZkDigest],
    ) -> Result<Vec<ZkDigest>, StorageError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| StorageError::Db(e.to_string()))?;
        let tbl = read_txn
            .open_table(NULLIFIERS_TABLE)
            .map_err(|e| StorageError::Db(e.to_string()))?;
        let mut spent = Vec::new();
        for nf in candidates {
            let nf_bytes = nf.to_bytes();
            if tbl
                .get(nf_bytes.as_slice())
                .map_err(|e| StorageError::Db(e.to_string()))?
                .is_some()
            {
                spent.push(*nf);
            }
        }
        Ok(spent)
    }
}

fn encode<T: Serialize>(val: T) -> Result<Vec<u8>, StorageError> {
    bincode::serde::encode_to_vec(val, bincode::config::standard())
        .map_err(|e| StorageError::Codec(e.to_string()))
}

fn decode<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T, StorageError> {
    let (v, _): (T, usize) = bincode::serde::decode_from_slice(bytes, bincode::config::standard())
        .map_err(|e| StorageError::Codec(e.to_string()))?;
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use skerv_core::{genesis_block, Network, RemovalRecordData, Transaction, TxInputData, ZkDigest};
    use skerv_crypto::{bytes40_to_canonical_zk, StealthWalletKeys};

    #[test]
    fn test_archival_seed_recovery_after_stark_pruning() {
        let dir = std::env::temp_dir().join(format!("skerv_test_arch_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("chain.redb");

        let store = ChainStore::open(&db_path, NodeMode::Archival).unwrap();
        let wallet = StealthWalletKeys::from_master_seed(b"recovery-test-seed-material-32bytes");
        let addr = wallet.public_address();
        let (out0, _, _) = addr.create_stealth_output(123_456_789, 11).unwrap();
        let (out1, _, _) = addr.create_stealth_output(0, 11).unwrap();

        let mut blk = genesis_block(Network::Testnet);
        blk.header.height = 1;
        blk.transactions.push(Transaction {
            version: 1,
            anchor_root: ZkDigest::ZERO,
            anchor_height: 0,
            inputs: [
                TxInputData {
                    removal_record: RemovalRecordData {
                        nullifier_commitment: bytes40_to_canonical_zk(&[1u8; 40]),
                    },
                },
                TxInputData {
                    removal_record: RemovalRecordData {
                        nullifier_commitment: bytes40_to_canonical_zk(&[2u8; 40]),
                    },
                },
            ],
            outputs: [out0.clone(), out1],
            fee: skerv_core::FEE_FLOOR,
            stark_proof: vec![0xAA; 65_000],
        });

        let archived = vec![ArchivedStealthRecord {
            block_height: 1,
            aocl_leaf_index: 0,
            output: out0,
        }];
        store
            .put_block(&blk, &archived, &MutatorSet::new(), &FeeRingBuffer::new())
            .unwrap();

        store.prune_block_stark_proofs(1).unwrap();
        let pruned_blk = store.get_block(&blk.header.hash()).unwrap().unwrap();
        assert!(pruned_blk.transactions[0].stark_proof.is_empty());

        let records = store.get_archival_outputs(0, 10).unwrap();
        assert_eq!(records.len(), 1);
        let recovered = wallet
            .try_scan_output(&records[0].output)
            .unwrap()
            .expect("wallet must recover note after STARK pruning");
        assert_eq!(recovered.0.amount, 123_456_789);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_atomic_reorg_storage_and_nullifier_rollback() {
        let dir = std::env::temp_dir().join(format!("skerv_test_reorg_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = ChainStore::open(dir.join("chain.redb"), NodeMode::Archival).unwrap();

        let g = genesis_block(Network::Testnet);
        let ms0 = MutatorSet::new();
        let ring0 = FeeRingBuffer::new();
        store.put_block(&g, &[], &ms0, &ring0).unwrap();

        let wallet = StealthWalletKeys::from_master_seed(b"reorg-nullifier-test-seed-32bytes");
        let addr = wallet.public_address();
        let (out0, _, _) = addr.create_stealth_output(100, 10).unwrap();
        let (out1, _, _) = addr.create_stealth_output(0, 10).unwrap();

        let nf_a = bytes40_to_canonical_zk(&[0x11; 40]);
        let nf_b = bytes40_to_canonical_zk(&[0x22; 40]);

        // Branch A spends nf_a at height 1
        let mut b1a = g.clone();
        b1a.header.height = 1;
        b1a.header.prev_hash = g.header.hash();
        b1a.header.nonce = 111;
        b1a.transactions.push(Transaction {
            version: 1,
            anchor_root: ms0.aocl_root(),
            anchor_height: 0,
            inputs: [
                TxInputData {
                    removal_record: RemovalRecordData {
                        nullifier_commitment: nf_a,
                    },
                },
                TxInputData {
                    removal_record: RemovalRecordData {
                        nullifier_commitment: bytes40_to_canonical_zk(&[0x12; 40]),
                    },
                },
            ],
            outputs: [out0.clone(), out1.clone()],
            fee: skerv_core::FEE_FLOOR,
            stark_proof: vec![],
        });
        let mut ms1a = ms0.clone();
        ms1a.add_commitment(bytes40_to_canonical_zk(&[0xA1; 40]));
        store.put_block(&b1a, &[], &ms1a, &ring0).unwrap();
        assert!(store.is_nullifier_spent(&nf_a).unwrap());
        assert!(!store.is_nullifier_spent(&nf_b).unwrap());

        // Branch B spends nf_b at height 1 -> 2
        let mut b1b = g.clone();
        b1b.header.height = 1;
        b1b.header.prev_hash = g.header.hash();
        b1b.header.nonce = 222;
        b1b.transactions.push(Transaction {
            version: 1,
            anchor_root: ms0.aocl_root(),
            anchor_height: 0,
            inputs: [
                TxInputData {
                    removal_record: RemovalRecordData {
                        nullifier_commitment: nf_b,
                    },
                },
                TxInputData {
                    removal_record: RemovalRecordData {
                        nullifier_commitment: bytes40_to_canonical_zk(&[0x23; 40]),
                    },
                },
            ],
            outputs: [out0, out1],
            fee: skerv_core::FEE_FLOOR,
            stark_proof: vec![],
        });
        let mut ms1b = ms0.clone();
        ms1b.add_commitment(bytes40_to_canonical_zk(&[0xB1; 40]));

        let mut b2b = b1b.clone();
        b2b.header.height = 2;
        b2b.header.prev_hash = b1b.header.hash();
        b2b.header.nonce = 333;
        b2b.transactions.clear();
        let mut ms2b = ms1b.clone();
        ms2b.add_commitment(bytes40_to_canonical_zk(&[0xB2; 40]));

        store
            .commit_reorg(
                0,
                1,
                &[b1b.clone(), b2b.clone()],
                &[
                    StateSnapshot {
                        mutator_set: ms1b,
                        fee_ring: ring0.clone(),
                    },
                    StateSnapshot {
                        mutator_set: ms2b.clone(),
                        fee_ring: ring0,
                    },
                ],
                &[vec![], vec![]],
            )
            .unwrap();

        assert_eq!(store.get_tip_height().unwrap(), Some(2));
        assert_eq!(store.get_hash_by_height(1).unwrap(), Some(b1b.header.hash()));
        assert_eq!(store.get_hash_by_height(2).unwrap(), Some(b2b.header.hash()));
        assert_eq!(store.get_mutator_set().unwrap().unwrap().root(), ms2b.root());
        // Orphaned nf_a cleanly rolled back; winning nf_b cleanly committed!
        assert!(!store.is_nullifier_spent(&nf_a).unwrap());
        assert!(store.is_nullifier_spent(&nf_b).unwrap());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_db_schema_version_enforced() {
        let dir = std::env::temp_dir().join(format!("skerv_test_schema_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("chain.redb");

        {
            let store = ChainStore::open(&db_path, NodeMode::Archival).unwrap();
            assert_eq!(store.schema_version().unwrap(), DB_SCHEMA_VERSION);
            // Simulate a future incompatible schema version written into META_TABLE
            let wt = store.db.begin_write().unwrap();
            {
                let mut meta = wt.open_table(META_TABLE).unwrap();
                let future_v = 99u32.to_le_bytes();
                meta.insert("schema_version", future_v.as_slice()).unwrap();
            }
            wt.commit().unwrap();
        }

        let err = ChainStore::open(&db_path, NodeMode::Archival).err().unwrap();
        assert!(err.to_string().contains("incompatible database schema version"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
