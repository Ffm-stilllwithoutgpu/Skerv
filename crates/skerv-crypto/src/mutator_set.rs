//! Commitment-set ledger state (`MutatorSet`):
//! - **Depth-31 Append-Only Commitment List (`AoclFrontier`)**: tracks up to `2^31`
//!   (~2.15 billion) Tip5 note commitments using a 1,240-byte frontier in RAM.
//! - **Wallet-side `LocalAoclTree`**: builds Depth-31 authentication paths locally without
//!   querying leaf indices from remote nodes.
//! - **Nullifier accumulator (`NullifierAcc`)**: constant-size rolling BLAKE3 commitment
//!   paired with a disk-indexed `redb` nullifier B-tree table.
//! - **10-block `AnchorWindow`**: keeps pending transactions valid across recent blocks (~20 min).

use crate::zk_primitives::{
    bytes40_to_canonical_digest, digest_to_zk, zk_dummy_nullifier, zk_merkle_merge,
    zk_real_nullifier, zk_to_digest, AOCL_TREE_DEPTH,
};
use serde::{Deserialize, Serialize};
use skerv_core::{Hash, RemovalRecordData, ZkDigest, MUTATOR_SET_ANCHOR_WINDOW};
use std::collections::{BTreeMap, VecDeque};
use std::sync::OnceLock;
use thiserror::Error;
use triton_vm::prelude::Digest;

/// 31 sibling digests from leaf level (`0`) to top level (`30`) for Triton VM `merkle_step`.
pub type AoclAuthPath = Vec<ZkDigest>;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum MutatorSetError {
    #[error("double-spend detected: nullifier has already been spent")]
    DoubleSpend,
    #[error("invalid non-canonical nullifier commitment")]
    NonCanonicalNullifier,
    #[error("anchor root {root} at height {height} is outside the anchor window")]
    ExpiredAnchorRoot { root: ZkDigest, height: u64 },
    #[error("commitment tree Depth-31 capacity reached")]
    TreeFull,
    #[error("invalid non-canonical note commitment")]
    NonCanonicalCommitment,
    #[error("corrupted frontier state")]
    CorruptedFrontier,
    #[error("OS CSPRNG failure")]
    RngFailed,
}

/// Precomputed empty-subtree zero hashes for the Depth-31 Tip5 Merkle tree.
pub fn empty_subtree_roots() -> &'static [Digest; (AOCL_TREE_DEPTH as usize) + 1] {
    static ZEROS: OnceLock<[Digest; (AOCL_TREE_DEPTH as usize) + 1]> = OnceLock::new();
    ZEROS.get_or_init(|| {
        let mut z = [Digest::default(); (AOCL_TREE_DEPTH as usize) + 1];
        for d in 1..=(AOCL_TREE_DEPTH as usize) {
            z[d] = zk_merkle_merge(z[d - 1], z[d - 1]);
        }
        z
    })
}

/// O(1)-RAM Depth-31 incremental Tip5 Merkle frontier (Append-Only Commitment List, 1,240 bytes).
/// Produces the exact Depth-31 Tip5 Merkle root verified by Triton VM's `merkle_step`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AoclFrontier {
    leaf_count: u64,
    cached_root: ZkDigest,
    frontier: Vec<ZkDigest>,
}

impl Default for AoclFrontier {
    fn default() -> Self {
        Self::new()
    }
}

impl AoclFrontier {
    pub fn new() -> Self {
        let zeros = empty_subtree_roots();
        let frontier = (0..AOCL_TREE_DEPTH as usize)
            .map(|d| digest_to_zk(zeros[d]))
            .collect();
        Self {
            leaf_count: 0,
            cached_root: digest_to_zk(zeros[AOCL_TREE_DEPTH as usize]),
            frontier,
        }
    }

    pub fn leaf_count(&self) -> u64 {
        self.leaf_count
    }

    pub fn root(&self) -> ZkDigest {
        self.cached_root
    }

    /// Fallible O(31)-time, O(1)-RAM append rejecting tree overflow, corrupted frontiers,
    /// and non-canonical Goldilocks digests without panicking.
    pub fn try_append(&mut self, commitment: ZkDigest) -> Result<u64, MutatorSetError> {
        let (idx, _) = self.try_append_updating_witnesses(commitment, &mut [], false)?;
        Ok(idx)
    }

    /// Append a canonical 40-byte Tip5 commitment while updating all tracked Depth-31
    /// authentication paths in O(1) per tracked note (eliminating full-tree rebuilds).
    /// When `track_this_leaf` is true, also returns the initial 31-element `AoclAuthPath`
    /// for the newly appended leaf.
    pub fn try_append_updating_witnesses(
        &mut self,
        commitment: ZkDigest,
        tracked: &mut [(u64, AoclAuthPath)],
        track_this_leaf: bool,
    ) -> Result<(u64, Option<AoclAuthPath>), MutatorSetError> {
        let depth = AOCL_TREE_DEPTH as usize;
        if self.frontier.len() != depth {
            return Err(MutatorSetError::CorruptedFrontier);
        }
        let max_leaves = 1u64 << AOCL_TREE_DEPTH;
        if self.leaf_count >= max_leaves {
            return Err(MutatorSetError::TreeFull);
        }
        let mut cur = zk_to_digest(&commitment).ok_or(MutatorSetError::NonCanonicalCommitment)?;
        let leaf_index = self.leaf_count;
        let zeros = empty_subtree_roots();

        let new_path = if track_this_leaf {
            let mut path = Vec::with_capacity(depth);
            for level in 0..depth {
                if ((leaf_index >> level) & 1) == 1 {
                    path.push(self.frontier[level]);
                } else {
                    path.push(digest_to_zk(zeros[level]));
                }
            }
            Some(path)
        } else {
            None
        };

        let mut level_nodes = [Digest::default(); AOCL_TREE_DEPTH as usize];
        let mut idx = leaf_index;
        for level in 0..depth {
            level_nodes[level] = cur;
            if (idx & 1) == 0 {
                self.frontier[level] = digest_to_zk(cur);
                cur = zk_merkle_merge(cur, zeros[level]);
            } else {
                let left = zk_to_digest(&self.frontier[level])
                    .ok_or(MutatorSetError::CorruptedFrontier)?;
                cur = zk_merkle_merge(left, cur);
            }
            idx >>= 1;
        }

        for (old_idx, old_path) in tracked.iter_mut() {
            if *old_idx < leaf_index && old_path.len() == depth {
                let diff = *old_idx ^ leaf_index;
                let h = (63 - diff.leading_zeros()) as usize;
                if h < depth {
                    old_path[h] = digest_to_zk(level_nodes[h]);
                }
            }
        }

        self.leaf_count = self.leaf_count.saturating_add(1);
        self.cached_root = digest_to_zk(cur);
        Ok((leaf_index, new_path))
    }

    /// Append a canonical 40-byte Tip5 note commitment in O(31) time and O(1) memory,
    /// returning its 0-based leaf index.
    pub fn append(&mut self, commitment: ZkDigest) -> u64 {
        self.try_append(commitment)
            .expect("commitment tree Depth-31 capacity or canonical invariant violated")
    }
}

/// Wallet-side sparse Depth-31 Tip5 Merkle tree used locally by `skrv-cli` (and tests) to compute
/// secret authentication paths for Triton VM `NonDeterminism` without querying remote nodes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LocalAoclTree {
    leaf_count: u64,
    cached_root: Option<ZkDigest>,
    nodes: BTreeMap<(u8, u64), ZkDigest>,
}

impl LocalAoclTree {
    pub fn new() -> Self {
        Self {
            leaf_count: 0,
            cached_root: Some(digest_to_zk(empty_subtree_roots()[AOCL_TREE_DEPTH as usize])),
            nodes: BTreeMap::new(),
        }
    }

    pub fn leaf_count(&self) -> u64 {
        self.leaf_count
    }

    fn get_node(&self, level: u8, index: u64) -> Digest {
        self.nodes
            .get(&(level, index))
            .and_then(zk_to_digest)
            .unwrap_or_else(|| empty_subtree_roots()[level as usize])
    }

    pub fn append(&mut self, commitment: ZkDigest) -> u64 {
        let max_leaves = 1u64 << AOCL_TREE_DEPTH;
        assert!(
            self.leaf_count < max_leaves,
            "commitment tree Depth-31 capacity reached"
        );
        let leaf_index = self.leaf_count;
        self.leaf_count += 1;

        let mut cur_digest = zk_to_digest(&commitment)
            .unwrap_or_else(|| bytes40_to_canonical_digest(&commitment.to_bytes()));
        let mut idx = leaf_index;
        self.nodes.insert((0, idx), digest_to_zk(cur_digest));

        for level in 0..AOCL_TREE_DEPTH {
            let sibling_idx = idx ^ 1;
            let sibling = self.get_node(level, sibling_idx);
            let parent = if idx & 1 == 0 {
                zk_merkle_merge(cur_digest, sibling)
            } else {
                zk_merkle_merge(sibling, cur_digest)
            };
            idx >>= 1;
            cur_digest = parent;
            self.nodes.insert((level + 1, idx), digest_to_zk(cur_digest));
        }

        self.cached_root = Some(digest_to_zk(cur_digest));
        leaf_index
    }

    pub fn root(&self) -> ZkDigest {
        self.cached_root
            .unwrap_or_else(|| digest_to_zk(empty_subtree_roots()[AOCL_TREE_DEPTH as usize]))
    }

    /// Return the 31 sibling digests from leaf level (`0`) to top level (`30`) for `leaf_index`.
    pub fn auth_path(&self, leaf_index: u64) -> Option<AoclAuthPath> {
        if leaf_index >= self.leaf_count {
            return None;
        }
        let mut siblings = Vec::with_capacity(AOCL_TREE_DEPTH as usize);
        let mut idx = leaf_index;
        for level in 0..AOCL_TREE_DEPTH {
            siblings.push(digest_to_zk(self.get_node(level, idx ^ 1)));
            idx >>= 1;
        }
        Some(siblings)
    }
}

/// Rolling BLAKE3 commitment accumulator for spent nullifiers.
///
/// Full nullifier membership is tracked on disk in `redb`'s indexed `NULLIFIERS_TABLE`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NullifierAcc {
    count: u64,
    rolling_hash: [u8; 32],
}

impl NullifierAcc {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn count(&self) -> u64 {
        self.count
    }

    /// Construct a `RemovalRecordData` for a real note being spent, bound to its exact
    /// in-circuit deterministic nullifier `zk_real_nullifier(commitment, leaf_index, spend_secret)`.
    pub fn build_real_removal_record(
        commitment: &ZkDigest,
        leaf_index: u64,
        spend_secret: &ZkDigest,
    ) -> RemovalRecordData {
        let c_d = zk_to_digest(commitment)
            .unwrap_or_else(|| bytes40_to_canonical_digest(&commitment.to_bytes()));
        let sk_d = zk_to_digest(spend_secret)
            .unwrap_or_else(|| bytes40_to_canonical_digest(&spend_secret.to_bytes()));
        let nullifier = digest_to_zk(zk_real_nullifier(c_d, leaf_index, sk_d));
        RemovalRecordData {
            nullifier_commitment: nullifier,
        }
    }

    /// Construct a dummy `RemovalRecordData` bound to `zk_dummy_nullifier(dummy_randomness)`.
    pub fn build_dummy_removal_record() -> Result<(RemovalRecordData, ZkDigest), MutatorSetError> {
        let mut raw = [0u8; 40];
        getrandom::fill(&mut raw).map_err(|_| MutatorSetError::RngFailed)?;
        let rand_d = bytes40_to_canonical_digest(&raw);
        let canonical_rand = digest_to_zk(rand_d);
        let nullifier = digest_to_zk(zk_dummy_nullifier(rand_d));
        Ok((
            RemovalRecordData {
                nullifier_commitment: nullifier,
            },
            canonical_rand,
        ))
    }

    /// Validate that a removal record carries a canonical 5-element Goldilocks Tip5 digest.
    pub fn validate_record_format(record: &RemovalRecordData) -> Result<(), MutatorSetError> {
        if zk_to_digest(&record.nullifier_commitment).is_none() {
            return Err(MutatorSetError::NonCanonicalNullifier);
        }
        Ok(())
    }

    /// Absorb a spent nullifier into the sequential BLAKE3 accumulator.
    pub fn record_spent(&mut self, record: &RemovalRecordData) -> Result<(), MutatorSetError> {
        Self::validate_record_format(record)?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"SKERV_NULLIFIER_ACC_V4");
        hasher.update(&self.rolling_hash);
        hasher.update(&record.nullifier_commitment.to_bytes());
        hasher.update(&self.count.to_le_bytes());
        self.rolling_hash = *hasher.finalize().as_bytes();
        self.count = self.count.saturating_add(1);
        Ok(())
    }

    /// Compute the 32-byte commitment over the spent nullifier accumulator.
    pub fn digest(&self) -> Hash {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"SKERV_NULLIFIER_STATE_V4");
        hasher.update(&self.count.to_le_bytes());
        hasher.update(&self.rolling_hash);
        Hash(*hasher.finalize().as_bytes())
    }
}

/// Sliding 10-block anchor window of canonical Depth-31 `AoclFrontier` roots so mempool
/// transactions remain valid across recent blocks.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorWindow {
    anchors: VecDeque<(u64, ZkDigest)>,
}

impl AnchorWindow {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, height: u64, aocl_root: ZkDigest) {
        if self.anchors.len() >= MUTATOR_SET_ANCHOR_WINDOW {
            self.anchors.pop_front();
        }
        self.anchors.push_back((height, aocl_root));
    }

    pub fn contains(&self, anchor_height: u64, anchor_root: &ZkDigest) -> bool {
        self.anchors
            .iter()
            .any(|(h, r)| *h == anchor_height && r == anchor_root)
    }

    pub fn latest(&self) -> Option<(u64, ZkDigest)> {
        self.anchors.back().copied()
    }

    pub fn len(&self) -> usize {
        self.anchors.len()
    }

    pub fn is_empty(&self) -> bool {
        self.anchors.is_empty()
    }
}

/// Constant-size Mutator Set consensus state combining:
/// - Depth-31 `AoclFrontier` (Append-Only Commitment List, 1,240 bytes)
/// - `NullifierAcc` rolling commitment (40 bytes)
/// - 10-block `AnchorWindow` (~480 bytes)
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutatorSet {
    pub aocl: AoclFrontier,
    pub nullifiers: NullifierAcc,
    pub anchor_window: AnchorWindow,
}

impl MutatorSet {
    pub fn new() -> Self {
        let aocl = AoclFrontier::new();
        let mut anchor_window = AnchorWindow::new();
        anchor_window.push(0, aocl.root());
        Self {
            aocl,
            nullifiers: NullifierAcc::new(),
            anchor_window,
        }
    }

    /// Add a new note commitment to the Depth-31 frontier and return its leaf index.
    pub fn try_add_commitment(&mut self, commitment: ZkDigest) -> Result<u64, MutatorSetError> {
        self.aocl.try_append(commitment)
    }

    /// Add a new note commitment to the Depth-31 frontier and return its leaf index.
    pub fn add_commitment(&mut self, commitment: ZkDigest) -> u64 {
        self.aocl.append(commitment)
    }

    /// Current Depth-31 Tip5 Merkle root (used as `anchor_root` in Triton VM STARK proofs).
    pub fn aocl_root(&self) -> ZkDigest {
        self.aocl.root()
    }

    /// Validate that `(anchor_height, anchor_root)` is in the anchor window,
    /// `record` has canonical format, and `is_spent(nullifier)` is false.
    pub fn verify_removal_with_anchor<F>(
        &self,
        anchor_height: u64,
        anchor_root: &ZkDigest,
        record: &RemovalRecordData,
        is_spent: F,
    ) -> Result<(), MutatorSetError>
    where
        F: FnOnce(&ZkDigest) -> bool,
    {
        if !self.anchor_window.contains(anchor_height, anchor_root) {
            return Err(MutatorSetError::ExpiredAnchorRoot {
                root: *anchor_root,
                height: anchor_height,
            });
        }
        NullifierAcc::validate_record_format(record)?;
        if is_spent(&record.nullifier_commitment) {
            return Err(MutatorSetError::DoubleSpend);
        }
        Ok(())
    }

    /// Record a spent nullifier in the O(1) rolling accumulator.
    pub fn apply_removal(&mut self, record: &RemovalRecordData) -> Result<(), MutatorSetError> {
        self.nullifiers.record_spent(record)
    }

    /// Finalize a block at `height`, recording the new Depth-31 root in the anchor window
    /// and returning the combined Mutator Set state root for `BlockHeader`.
    pub fn commit_block_root(&mut self, height: u64) -> Hash {
        let aocl_r = self.aocl.root();
        self.anchor_window.push(height, aocl_r);
        self.root()
    }

    /// Compute the canonical 32-byte Mutator Set root committed in `BlockHeader`.
    pub fn root(&self) -> Hash {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"SKERV_MUTATOR_SET_ROOT_V4");
        hasher.update(&self.aocl.root().to_bytes());
        hasher.update(self.nullifiers.digest().as_bytes());
        Hash(*hasher.finalize().as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zk_primitives::bytes40_to_canonical_zk;
    use skerv_core::{genesis_block, Network};
    use std::collections::HashSet;

    #[test]
    fn test_genesis_empty_mutator_set_root_matches() {
        let ms = MutatorSet::new();
        assert_eq!(genesis_block(Network::Mainnet).header.mutator_set_root, ms.root());
        assert_eq!(genesis_block(Network::Testnet).header.mutator_set_root, ms.root());
    }

    #[test]
    fn test_aocl_frontier_matches_local_tree_and_auth_path() {
        let mut frontier = AoclFrontier::new();
        let mut local = LocalAoclTree::new();
        assert_eq!(frontier.root(), local.root());

        let mut commits = Vec::new();
        for i in 0u64..17 {
            let mut raw = [0u8; 40];
            raw[..8].copy_from_slice(&i.to_le_bytes());
            raw[8] = 0xAA;
            let commit = bytes40_to_canonical_zk(&raw);
            let idx_f = frontier.append(commit);
            let idx_l = local.append(commit);
            assert_eq!(idx_f, idx_l);
            assert_eq!(frontier.root(), local.root());
            commits.push(commit);
        }

        // Verify auth path recomputes exact root for an arbitrary leaf
        let leaf_idx = 11u64;
        let path = local.auth_path(leaf_idx).expect("auth path");
        assert_eq!(path.len(), AOCL_TREE_DEPTH as usize);
        let mut cur = zk_to_digest(&commits[leaf_idx as usize]).unwrap();
        let mut idx = leaf_idx;
        for sib_zk in path {
            let sib = zk_to_digest(&sib_zk).unwrap();
            cur = if idx & 1 == 0 {
                zk_merkle_merge(cur, sib)
            } else {
                zk_merkle_merge(sib, cur)
            };
            idx >>= 1;
        }
        assert_eq!(digest_to_zk(cur), local.root());
    }

    #[test]
    fn test_nullifier_double_spend_and_anchor_window() {
        let mut ms = MutatorSet::new();
        let mut spent = HashSet::new();

        let commit = bytes40_to_canonical_zk(&[7u8; 40]);
        let sk = bytes40_to_canonical_zk(&[9u8; 40]);
        let leaf_idx = ms.add_commitment(commit);
        ms.commit_block_root(1);
        let root_1 = ms.aocl_root();

        let rr = NullifierAcc::build_real_removal_record(&commit, leaf_idx, &sk);

        // Advance blocks while root_1 stays inside anchor window
        for h in 2u64..=(MUTATOR_SET_ANCHOR_WINDOW as u64) {
            ms.commit_block_root(h);
        }

        assert!(ms
            .verify_removal_with_anchor(1, &root_1, &rr, |nf| spent.contains(nf))
            .is_ok());

        ms.apply_removal(&rr).unwrap();
        spent.insert(rr.nullifier_commitment);

        assert_eq!(
            ms.verify_removal_with_anchor(1, &root_1, &rr, |nf| spent.contains(nf)),
            Err(MutatorSetError::DoubleSpend)
        );

        // Advance one more block so height 1 expires from the anchor window
        ms.commit_block_root((MUTATOR_SET_ANCHOR_WINDOW as u64) + 1);
        let (rr_dummy, _) = NullifierAcc::build_dummy_removal_record().unwrap();
        assert!(matches!(
            ms.verify_removal_with_anchor(1, &root_1, &rr_dummy, |nf| spent.contains(nf)),
            Err(MutatorSetError::ExpiredAnchorRoot { .. })
        ));
    }

    #[test]
    fn test_leaf_index_binding_prevents_faerie_gold_collision() {
        let commit = bytes40_to_canonical_zk(&[42u8; 40]);
        let sk = bytes40_to_canonical_zk(&[99u8; 40]);
        let rr0 = NullifierAcc::build_real_removal_record(&commit, 0, &sk);
        let rr1 = NullifierAcc::build_real_removal_record(&commit, 1, &sk);
        assert_ne!(rr0.nullifier_commitment, rr1.nullifier_commitment);
    }

    #[test]
    fn test_incremental_witness_updates_match_full_local_tree() {
        let mut frontier = AoclFrontier::new();
        let mut local = LocalAoclTree::new();
        let mut tracked: Vec<(u64, AoclAuthPath)> = Vec::new();

        for i in 0u64..75 {
            let mut raw = [0u8; 40];
            raw[..8].copy_from_slice(&i.to_le_bytes());
            raw[8] = 0x5C;
            let commit = bytes40_to_canonical_zk(&raw);
            let track = i % 3 == 0 || i == 1 || i == 74;
            let (idx_f, path_opt) = frontier
                .try_append_updating_witnesses(commit, &mut tracked, track)
                .unwrap();
            let idx_l = local.append(commit);
            assert_eq!(idx_f, idx_l);
            if let Some(p) = path_opt {
                tracked.push((idx_f, p));
            }
            assert_eq!(frontier.root(), local.root());
        }

        for (idx, inc_path) in &tracked {
            let expected = local.auth_path(*idx).expect("local path");
            assert_eq!(inc_path, &expected, "mismatch at leaf {idx}");
        }
    }
}
