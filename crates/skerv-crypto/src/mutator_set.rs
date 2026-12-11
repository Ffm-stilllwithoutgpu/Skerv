//! Commitment-set ledger state (`MutatorSet`):
//! - **Depth-40 Append-Only Commitment List (`AoclFrontier`)**: tracks up to `2^40`
//!   note commitments using a 1,280-byte frontier in RAM.
//! - **Wallet-side `LocalAoclTree`**: builds Depth-40 `MerklePath`s locally without
//!   querying leaf indices from remote nodes.
//! - **Nullifier accumulator (`NullifierAcc`)**: constant-size rolling BLAKE3 commitment
//!   paired with a disk-indexed `redb` nullifier B-tree table.
//! - **16-block `AnchorWindow`**: keeps pending transactions valid across recent blocks (~32 min).

use crate::zk_primitives::{
    bytes_to_canonical_word, hash_to_word, word_to_hash, zk_dummy_nullifier, zk_merkle_merge,
    zk_real_nullifier, AOCL_TREE_DEPTH,
};
use miden_vm::{
    crypto::merkle::{MerklePath, MerkleStore},
    Word,
};
use serde::{Deserialize, Serialize};
use skerv_core::{Hash, RemovalRecordData, MUTATOR_SET_ANCHOR_WINDOW};
use std::collections::{BTreeMap, VecDeque};
use std::sync::OnceLock;
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum MutatorSetError {
    #[error("double-spend detected: nullifier has already been spent")]
    DoubleSpend,
    #[error("invalid non-canonical nullifier commitment")]
    NonCanonicalNullifier,
    #[error("anchor root {root} at height {height} is outside the anchor window")]
    ExpiredAnchorRoot { root: Hash, height: u64 },
    #[error("AOCL Depth-40 tree capacity reached")]
    TreeFull,
    #[error("OS CSPRNG failure")]
    RngFailed,
}

/// Precomputed empty-subtree zero hashes for Depth-40 Eidos Merkle Tree.
pub fn empty_subtree_roots() -> &'static [Word; (AOCL_TREE_DEPTH as usize) + 1] {
    static ZEROS: OnceLock<[Word; (AOCL_TREE_DEPTH as usize) + 1]> = OnceLock::new();
    ZEROS.get_or_init(|| {
        let mut z = [Word::default(); (AOCL_TREE_DEPTH as usize) + 1];
        for d in 1..=(AOCL_TREE_DEPTH as usize) {
            z[d] = zk_merkle_merge(z[d - 1], z[d - 1]);
        }
        z
    })
}

/// O(1)-RAM Depth-40 incremental Merkle frontier (Append-Only Commitment List, 1,280 bytes).
/// Produces the exact Depth-40 Eidos Merkle root verified by Miden VM's `mtree_verify`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AoclFrontier {
    leaf_count: u64,
    cached_root: Hash,
    frontier: Vec<Hash>,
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
            .map(|d| word_to_hash(zeros[d]))
            .collect();
        Self {
            leaf_count: 0,
            cached_root: word_to_hash(zeros[AOCL_TREE_DEPTH as usize]),
            frontier,
        }
    }

    pub fn leaf_count(&self) -> u64 {
        self.leaf_count
    }

    pub fn root(&self) -> Hash {
        self.cached_root
    }

    /// Append a canonical 32-byte note commitment in O(40) time and O(1) memory,
    /// returning its 0-based leaf index.
    pub fn append(&mut self, commitment: Hash) -> u64 {
        let max_leaves = 1u64 << AOCL_TREE_DEPTH;
        assert!(self.leaf_count < max_leaves, "AOCL Depth-40 tree capacity reached");
        let leaf_index = self.leaf_count;
        self.leaf_count = self.leaf_count.saturating_add(1);

        let zeros = empty_subtree_roots();
        let mut cur =
            hash_to_word(&commitment).unwrap_or_else(|| bytes_to_canonical_word(&commitment.0));
        let mut idx = leaf_index;

        for level in 0..(AOCL_TREE_DEPTH as usize) {
            if (idx & 1) == 0 {
                self.frontier[level] = word_to_hash(cur);
                cur = zk_merkle_merge(cur, zeros[level]);
            } else {
                let left = hash_to_word(&self.frontier[level]).unwrap_or(zeros[level]);
                cur = zk_merkle_merge(left, cur);
            }
            idx >>= 1;
        }

        self.cached_root = word_to_hash(cur);
        leaf_index
    }
}

/// Wallet-side sparse Depth-40 Merkle tree used locally by `skrv-cli` (and tests) to compute
/// secret `MerklePath`s for Miden VM `AdviceInputs` without revealing leaf indices to any node.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LocalAoclTree {
    leaf_count: u64,
    cached_root: Option<Hash>,
    nodes: BTreeMap<(u8, u64), Hash>,
}

impl LocalAoclTree {
    pub fn new() -> Self {
        Self {
            leaf_count: 0,
            cached_root: Some(word_to_hash(empty_subtree_roots()[AOCL_TREE_DEPTH as usize])),
            nodes: BTreeMap::new(),
        }
    }

    pub fn leaf_count(&self) -> u64 {
        self.leaf_count
    }

    fn get_node(&self, level: u8, index: u64) -> Word {
        self.nodes
            .get(&(level, index))
            .and_then(hash_to_word)
            .unwrap_or_else(|| empty_subtree_roots()[level as usize])
    }

    pub fn append(&mut self, commitment: Hash) -> u64 {
        let leaf_index = self.leaf_count;
        self.leaf_count += 1;

        let mut cur_word =
            hash_to_word(&commitment).unwrap_or_else(|| bytes_to_canonical_word(&commitment.0));
        let mut idx = leaf_index;
        self.nodes.insert((0, idx), word_to_hash(cur_word));

        for level in 0..AOCL_TREE_DEPTH {
            let sibling_idx = idx ^ 1;
            let sibling = self.get_node(level, sibling_idx);
            let parent = if idx & 1 == 0 {
                zk_merkle_merge(cur_word, sibling)
            } else {
                zk_merkle_merge(sibling, cur_word)
            };
            idx >>= 1;
            cur_word = parent;
            self.nodes.insert((level + 1, idx), word_to_hash(cur_word));
        }

        self.cached_root = Some(word_to_hash(cur_word));
        leaf_index
    }

    pub fn root(&self) -> Hash {
        self.cached_root
            .unwrap_or_else(|| word_to_hash(empty_subtree_roots()[AOCL_TREE_DEPTH as usize]))
    }

    pub fn merkle_path(&self, leaf_index: u64) -> Option<MerklePath> {
        if leaf_index >= self.leaf_count {
            return None;
        }
        let mut siblings = Vec::with_capacity(AOCL_TREE_DEPTH as usize);
        let mut idx = leaf_index;
        for level in 0..AOCL_TREE_DEPTH {
            siblings.push(self.get_node(level, idx ^ 1));
            idx >>= 1;
        }
        Some(MerklePath::new(siblings))
    }

    pub fn add_leaf_path_to_store(&self, leaf_index: u64, store: &mut MerkleStore) -> Option<Word> {
        let leaf = self.get_node(0, leaf_index);
        let path = self.merkle_path(leaf_index)?;
        store.add_merkle_path(leaf_index, leaf, path).ok()
    }
}

/// Helper constructors and O(1) rolling commitment accumulator for deterministic nullifiers.
///
/// The unbounded nullifier membership set itself is stored on disk in `redb`'s indexed
/// `NULLIFIERS_TABLE` (zero RAM growth, zero Bloom-filter saturation forever!).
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
        commitment: &Hash,
        leaf_index: u64,
        spend_secret: &[u8; 32],
    ) -> RemovalRecordData {
        let c_w = hash_to_word(commitment).unwrap_or_else(|| bytes_to_canonical_word(&commitment.0));
        let sk_w = bytes_to_canonical_word(spend_secret);
        let nullifier = word_to_hash(zk_real_nullifier(c_w, leaf_index, sk_w));
        RemovalRecordData {
            nullifier_commitment: nullifier,
        }
    }

    /// Construct a cryptographically indistinguishable dummy `RemovalRecordData` bound to
    /// its in-circuit `zk_dummy_nullifier(dummy_randomness)`.
    pub fn build_dummy_removal_record() -> Result<(RemovalRecordData, [u8; 32]), MutatorSetError> {
        let mut raw = [0u8; 32];
        getrandom::fill(&mut raw).map_err(|_| MutatorSetError::RngFailed)?;
        let rand_w = bytes_to_canonical_word(&raw);
        let canonical_rand = word_to_hash(rand_w).0;
        let nullifier = word_to_hash(zk_dummy_nullifier(rand_w));
        Ok((
            RemovalRecordData {
                nullifier_commitment: nullifier,
            },
            canonical_rand,
        ))
    }

    /// Validate that a removal record carries a canonical Goldilocks `Word` nullifier.
    pub fn validate_record_format(record: &RemovalRecordData) -> Result<(), MutatorSetError> {
        if hash_to_word(&record.nullifier_commitment).is_none() {
            return Err(MutatorSetError::NonCanonicalNullifier);
        }
        Ok(())
    }

    /// Absorb a spent nullifier into the collision-resistant sequential BLAKE3 accumulator.
    pub fn record_spent(&mut self, record: &RemovalRecordData) -> Result<(), MutatorSetError> {
        Self::validate_record_format(record)?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"SKERV_NULLIFIER_ACC_V4");
        hasher.update(&self.rolling_hash);
        hasher.update(record.nullifier_commitment.as_bytes());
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

/// Sliding 16-block anchor window of canonical Depth-40 `AoclFrontier` roots so mempool
/// transactions remain valid across new blocks.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorWindow {
    anchors: VecDeque<(u64, Hash)>,
}

impl AnchorWindow {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, height: u64, aocl_root: Hash) {
        if self.anchors.len() >= MUTATOR_SET_ANCHOR_WINDOW {
            self.anchors.pop_front();
        }
        self.anchors.push_back((height, aocl_root));
    }

    pub fn contains(&self, anchor_height: u64, anchor_root: &Hash) -> bool {
        self.anchors
            .iter()
            .any(|(h, r)| *h == anchor_height && r == anchor_root)
    }

    pub fn latest(&self) -> Option<(u64, Hash)> {
        self.anchors.back().copied()
    }

    pub fn len(&self) -> usize {
        self.anchors.len()
    }

    pub fn is_empty(&self) -> bool {
        self.anchors.is_empty()
    }
}

/// Constant-size (~2 KB) Mutator Set consensus state combining:
/// - Depth-40 `AoclFrontier` (Append-Only Commitment List, 1,280 bytes)
/// - `NullifierAcc` rolling commitment (40 bytes)
/// - 16-block `AnchorWindow` (~640 bytes)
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

    /// Add a new note commitment to the Depth-40 AOCL frontier and return its leaf index.
    pub fn add_commitment(&mut self, commitment: Hash) -> u64 {
        self.aocl.append(commitment)
    }

    /// Current Depth-40 AOCL Merkle root (used as `anchor_root` in Miden ZK-STARK proofs).
    pub fn aocl_root(&self) -> Hash {
        self.aocl.root()
    }

    /// Validate that `(anchor_height, anchor_root)` is in the 16-block anchor window,
    /// `record` has canonical format, and `is_spent(nullifier)` is false.
    pub fn verify_removal_with_anchor<F>(
        &self,
        anchor_height: u64,
        anchor_root: &Hash,
        record: &RemovalRecordData,
        is_spent: F,
    ) -> Result<(), MutatorSetError>
    where
        F: FnOnce(&Hash) -> bool,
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

    /// Finalize a block at `height`, recording the new Depth-40 AOCL root in the 16-block
    /// anchor window and returning the combined Mutator Set state root for `BlockHeader`.
    pub fn commit_block_root(&mut self, height: u64) -> Hash {
        let aocl_r = self.aocl.root();
        self.anchor_window.push(height, aocl_r);
        self.root()
    }

    /// Compute the canonical 32-byte Mutator Set root committed in `BlockHeader`.
    pub fn root(&self) -> Hash {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"SKERV_MUTATOR_SET_ROOT_V3");
        hasher.update(self.aocl.root().as_bytes());
        hasher.update(self.nullifiers.digest().as_bytes());
        Hash(*hasher.finalize().as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn test_depth40_frontier_matches_full_local_tree_bit_for_bit() {
        let mut frontier = AoclFrontier::new();
        let mut local = LocalAoclTree::new();
        assert_eq!(frontier.root(), local.root());

        for i in 0u64..250 {
            let mut raw = [0u8; 32];
            raw[..8].copy_from_slice(&i.to_le_bytes());
            let c = word_to_hash(bytes_to_canonical_word(&raw));
            assert_eq!(frontier.append(c), local.append(c));
            assert_eq!(frontier.root(), local.root(), "mismatch at leaf {i}");
        }

        // Verify constant O(1) serialized size (~1.3 KB regardless of tree growth!)
        let bytes = bincode::serde::encode_to_vec(&frontier, bincode::config::standard()).unwrap();
        assert!(bytes.len() < 2_048, "frontier bloated to {} bytes", bytes.len());
    }

    #[test]
    fn test_mutator_set_anchor_window_and_zero_saturation_nullifiers() {
        let mut ms = MutatorSet::new();
        let mut spent = HashSet::new();

        let c1 = word_to_hash(bytes_to_canonical_word(&[1u8; 32]));
        ms.add_commitment(c1);
        ms.commit_block_root(1);
        let root_h1 = ms.aocl_root();

        for h in 2u64..=(MUTATOR_SET_ANCHOR_WINDOW as u64) {
            let c = word_to_hash(bytes_to_canonical_word(&[h as u8; 32]));
            ms.add_commitment(c);
            ms.commit_block_root(h);
        }
        assert!(ms.anchor_window.contains(1, &root_h1));

        let rr = NullifierAcc::build_real_removal_record(&c1, 0, &[7u8; 32]);
        ms.verify_removal_with_anchor(1, &root_h1, &rr, |nf| spent.contains(nf))
            .expect("valid within anchor window");
        spent.insert(rr.nullifier_commitment);
        ms.apply_removal(&rr).unwrap();

        // Faerie Gold protection: same commitment at a different leaf index produces a distinct nullifier
        let rr_leaf1 = NullifierAcc::build_real_removal_record(&c1, 1, &[7u8; 32]);
        assert_ne!(rr.nullifier_commitment, rr_leaf1.nullifier_commitment);

        // Double spend immediately rejected with 0% false positives
        let err = ms
            .verify_removal_with_anchor(1, &root_h1, &rr, |nf| spent.contains(nf))
            .unwrap_err();
        assert_eq!(err, MutatorSetError::DoubleSpend);

        // One more block expires height 1 from the anchor window
        ms.commit_block_root((MUTATOR_SET_ANCHOR_WINDOW as u64) + 1);
        assert!(!ms.anchor_window.contains(1, &root_h1));
    }

    #[test]
    fn test_genesis_mutator_set_root_matches_empty_state() {
        let ms = MutatorSet::new();
        let mainnet = skerv_core::genesis_block(skerv_core::Network::Mainnet);
        let testnet = skerv_core::genesis_block(skerv_core::Network::Testnet);
        assert_eq!(mainnet.header.mutator_set_root, ms.root());
        assert_eq!(testnet.header.mutator_set_root, ms.root());
    }
}
