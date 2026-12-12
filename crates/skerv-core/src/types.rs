//! Core consensus data structures: blocks, headers, coinbase, and fixed 2-in/2-out transactions.

use crate::constants::{
    MAINNET_MAGIC, TESTNET_MAGIC, TX_INPUT_COUNT, TX_OUTPUT_COUNT,
};
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::Zeroize;

/// 256-bit unsigned integer (`[hi, lo]`) for overflow-proof cumulative PoW work over millennia.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Default, Hash, Serialize, Deserialize)]
pub struct U256 {
    pub hi: u128,
    pub lo: u128,
}

impl U256 {
    pub const ZERO: Self = Self { hi: 0, lo: 0 };

    pub const fn from_u128(v: u128) -> Self {
        Self { hi: 0, lo: v }
    }

    pub fn saturating_add_u128(self, rhs: u128) -> Self {
        let (lo, carry) = self.lo.overflowing_add(rhs);
        if carry {
            if self.hi == u128::MAX {
                return Self {
                    hi: u128::MAX,
                    lo: u128::MAX,
                };
            }
            Self {
                hi: self.hi + 1,
                lo,
            }
        } else {
            Self { hi: self.hi, lo }
        }
    }

    pub fn to_le_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[..16].copy_from_slice(&self.lo.to_le_bytes());
        out[16..].copy_from_slice(&self.hi.to_le_bytes());
        out
    }

    pub fn to_hex(self) -> String {
        format!("{:032x}{:032x}", self.hi, self.lo)
    }
}

impl fmt::Display for U256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// 32-byte BLAKE3 / canonical digest.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default, Serialize, Deserialize)]
pub struct Hash(pub [u8; 32]);

impl Hash {
    pub const ZERO: Self = Self([0u8; 32]);

    pub fn blake3(data: &[u8]) -> Self {
        Self(*blake3::hash(data).as_bytes())
    }

    pub fn blake3_domain(domain: &[u8], data: &[u8]) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(domain);
        hasher.update(data);
        Self(*hasher.finalize().as_bytes())
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Extract the top 128 bits as a big-endian `u128` for PoW target comparison.
    pub fn top_u128(&self) -> u128 {
        let mut buf = [0u8; 16];
        buf.copy_from_slice(&self.0[..16]);
        u128::from_be_bytes(buf)
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn from_hex(s: &str) -> Result<Self, hex::FromHexError> {
        let bytes = hex::decode(s)?;
        if bytes.len() != 32 {
            return Err(hex::FromHexError::InvalidStringLength);
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(Self(arr))
    }
}

impl fmt::Debug for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hash({}..)", &self.to_hex()[..16])
    }
}

impl fmt::Display for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// Canonical 5-element Goldilocks field digest (40 bytes / 320 bits) used for Tip5
/// commitments, nullifiers, stealth spend keys, and Depth-31 commitment tree roots.
#[derive(
    Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default, Serialize, Deserialize, Zeroize,
)]
pub struct ZkDigest(pub [u64; 5]);

impl ZkDigest {
    pub const ZERO: Self = Self([0u64; 5]);
    pub const BYTES: usize = 40;

    pub fn to_bytes(&self) -> [u8; 40] {
        let mut out = [0u8; 40];
        for (i, limb) in self.0.iter().enumerate() {
            out[i * 8..(i + 1) * 8].copy_from_slice(&limb.to_le_bytes());
        }
        out
    }

    pub fn from_bytes(bytes: &[u8; 40]) -> Self {
        let mut arr = [0u64; 5];
        for (i, limb) in arr.iter_mut().enumerate() {
            *limb = u64::from_le_bytes(bytes[i * 8..(i + 1) * 8].try_into().unwrap());
        }
        Self(arr)
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.to_bytes())
    }

    pub fn from_hex(s: &str) -> Result<Self, hex::FromHexError> {
        let bytes = hex::decode(s)?;
        if bytes.len() != Self::BYTES {
            return Err(hex::FromHexError::InvalidStringLength);
        }
        let arr: [u8; 40] = bytes.try_into().unwrap();
        Ok(Self::from_bytes(&arr))
    }
}

impl fmt::Debug for ZkDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ZkDigest({}..)", &self.to_hex()[..16])
    }
}

impl fmt::Display for ZkDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// Network selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Network {
    Mainnet,
    Testnet,
}

impl Network {
    pub fn magic(self) -> [u8; 4] {
        match self {
            Network::Mainnet => MAINNET_MAGIC,
            Network::Testnet => TESTNET_MAGIC,
        }
    }

    pub fn randomx_domain(self) -> &'static [u8] {
        match self {
            Network::Mainnet => crate::constants::RANDOMX_DOMAIN_MAINNET,
            Network::Testnet => crate::constants::RANDOMX_DOMAIN_TESTNET,
        }
    }

    pub fn initial_target(self) -> u128 {
        match self {
            Network::Mainnet => crate::constants::MAINNET_INITIAL_TARGET,
            Network::Testnet => crate::constants::TESTNET_INITIAL_TARGET,
        }
    }

    pub fn max_target(self) -> u128 {
        match self {
            Network::Mainnet => crate::constants::MAINNET_MAX_TARGET,
            Network::Testnet => crate::constants::TESTNET_MAX_TARGET,
        }
    }

    pub fn default_p2p_port(self) -> u16 {
        match self {
            Network::Mainnet => crate::constants::DEFAULT_P2P_PORT,
            Network::Testnet => crate::constants::TESTNET_P2P_PORT,
        }
    }

    pub fn default_rpc_port(self) -> u16 {
        match self {
            Network::Mainnet => crate::constants::DEFAULT_RPC_PORT,
            Network::Testnet => crate::constants::TESTNET_RPC_PORT,
        }
    }

    pub fn is_testnet(self) -> bool {
        matches!(self, Network::Testnet)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Network::Mainnet => "mainnet",
            Network::Testnet => "testnet",
        }
    }
}

/// Node operating mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NodeMode {
    /// Stores Mutator Set state, headers, and last 2,048 full blocks.
    Pruned,
    /// Default: retains full blocks plus ML-KEM-1024 stealth outputs for archival wallet recovery.
    Archival,
    /// Pruned full node paired with local mining template serving.
    Miner,
}

/// Serialized stealth output (FIPS 203 ML-KEM-1024 ciphertext + 1-byte view tag +
/// AES-256-GCM-SIV / XChaCha20-Poly1305 encrypted note).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StealthOutputData {
    /// In-circuit Tip5 commitment added to the Depth-31 commitment tree.
    pub commitment: ZkDigest,
    /// 1-byte view tag derived from BLAKE3 + SHA3-512 over the ML-KEM-1024 shared secret.
    pub view_tag: u8,
    /// ML-KEM-1024 ciphertext (1,568 bytes).
    pub kem_ciphertext: Vec<u8>,
    /// 24-byte outer XChaCha20-Poly1305 nonce (also folds into inner AES-256-GCM-SIV nonce).
    pub aead_nonce: [u8; 24],
    /// Constant-size 160-byte AEAD note ciphertext (AES-256-GCM-SIV inside XChaCha20-Poly1305).
    pub encrypted_note: Vec<u8>,
}

/// Deterministic nullifier proven inside the transaction STARK program.
///
/// Stored in an indexed `redb` B-tree with zero false positives.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemovalRecordData {
    /// Deterministic 320-bit Tip5 nullifier derived in-circuit from `(commitment, leaf_index, spend_secret)`
    /// (or a random-looking dummy nullifier for zero-value padding inputs).
    pub nullifier_commitment: ZkDigest,
}

/// Input entry inside a fixed 2-in / 2-out transaction.
///
/// Real inputs and zero-value dummy inputs share the same on-chain wire layout
/// (a single 40-byte canonical Tip5 nullifier commitment).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxInputData {
    pub removal_record: RemovalRecordData,
}

/// Standard Skerv transaction with fixed 2-in / 2-out shape.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transaction {
    /// Protocol version (v1).
    pub version: u16,
    /// Depth-31 commitment tree root anchor from any of the last 10 blocks.
    pub anchor_root: ZkDigest,
    /// Block height at which the anchor root was valid.
    pub anchor_height: u64,
    /// Exactly 2 inputs (real or zero-value dummy).
    pub inputs: [TxInputData; TX_INPUT_COUNT],
    /// Exactly 2 stealth outputs (real or zero-value dummy).
    pub outputs: [StealthOutputData; TX_OUTPUT_COUNT],
    /// Uniform dynamic fee required for the target block.
    pub fee: u64,
    /// Serialized ZK-STARK proof (prunable after confirmation).
    pub stark_proof: Vec<u8>,
}

impl Transaction {
    /// Canonical transaction ID (BLAKE3 over non-witness transaction body).
    pub fn txid(&self) -> Hash {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"SKERV_TXID_V2");
        hasher.update(&self.version.to_le_bytes());
        hasher.update(&self.anchor_root.to_bytes());
        hasher.update(&self.anchor_height.to_le_bytes());
        for inp in &self.inputs {
            hasher.update(&inp.removal_record.nullifier_commitment.to_bytes());
        }
        for out in &self.outputs {
            hasher.update(&out.commitment.to_bytes());
            hasher.update(&[out.view_tag]);
            hasher.update(&(out.kem_ciphertext.len() as u32).to_le_bytes());
            hasher.update(&out.kem_ciphertext);
            hasher.update(&out.aead_nonce);
            hasher.update(&(out.encrypted_note.len() as u32).to_le_bytes());
            hasher.update(&out.encrypted_note);
        }
        hasher.update(&self.fee.to_le_bytes());
        Hash(*hasher.finalize().as_bytes())
    }

    /// Canonical digest over all output stealth payloads (`view_tag`, `kem_ciphertext`,
    /// `aead_nonce`, `encrypted_note`). Bound in STARK public inputs to prevent relay or miner tampering.
    pub fn outputs_payload_hash(&self) -> Hash {
        Self::compute_outputs_payload_hash(&self.outputs)
    }

    /// Compute the canonical payload binding digest for a pair of stealth outputs.
    pub fn compute_outputs_payload_hash(outputs: &[StealthOutputData; TX_OUTPUT_COUNT]) -> Hash {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"SKERV_OUT_PAYLOAD_V2");
        for out in outputs {
            hasher.update(&[out.view_tag]);
            hasher.update(&(out.kem_ciphertext.len() as u32).to_le_bytes());
            hasher.update(&out.kem_ciphertext);
            hasher.update(&out.aead_nonce);
            hasher.update(&(out.encrypted_note.len() as u32).to_le_bytes());
            hasher.update(&out.encrypted_note);
        }
        Hash(*hasher.finalize().as_bytes())
    }

    /// Canonical witness digest committing every byte of `stark_proof`.
    pub fn witness_hash(&self) -> Hash {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"SKERV_WITNESS_V1");
        hasher.update(&(self.stark_proof.len() as u32).to_le_bytes());
        hasher.update(&self.stark_proof);
        Hash(*hasher.finalize().as_bytes())
    }

    /// Serialized wire size in bytes (returns `usize::MAX` on encoding error).
    pub fn serialized_size(&self) -> usize {
        bincode::serde::encode_to_vec(self, bincode::config::standard())
            .map(|v| v.len())
            .unwrap_or(usize::MAX)
    }

    /// Return a pruned copy with the historical STARK proof stripped while preserving
    /// ML-KEM-1024 ciphertexts and view tags for archival wallet recovery.
    pub fn pruned_for_archive(&self) -> Self {
        let mut copy = self.clone();
        copy.stark_proof.clear();
        copy
    }
}

/// Coinbase transaction paying block subsidy + mature FIFO fee share to the miner.
///
/// `reward` and `height + COINBASE_MATURITY` are public consensus values, while `owner_pk`
/// is a fresh one-time stealth key derived from an ML-KEM-1024 shared secret.
/// Exposing `(owner_pk, randomness)` lets every node verify that
/// `output.commitment == zk_note_commitment(reward, height + COINBASE_MATURITY, owner_pk, randomness)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoinbaseTx {
    /// Block height (prevents duplicate coinbase commitments).
    pub height: u64,
    /// Block subsidy + mature fee buffer payout.
    pub reward: u64,
    /// Stealth output to the miner (unlock_height = height + COINBASE_MATURITY).
    pub output: Option<StealthOutputData>,
    /// Unlinkable one-time receiving key for consensus commitment opening verification.
    pub owner_pk: ZkDigest,
    /// Canonical blinding factor for consensus commitment opening verification.
    pub randomness: ZkDigest,
    /// Arbitrary extra data (e.g., genesis news headline or miner extra-nonce).
    pub extra_data: Vec<u8>,
}

impl CoinbaseTx {
    /// Deterministic little-endian canonical byte encoding for consensus hashing and sizing
    /// (independent of serializer varint layout).
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(128 + self.extra_data.len());
        buf.extend_from_slice(&self.height.to_le_bytes());
        buf.extend_from_slice(&self.reward.to_le_bytes());
        match &self.output {
            None => buf.push(0),
            Some(out) => {
                buf.push(1);
                buf.extend_from_slice(&out.commitment.to_bytes());
                buf.push(out.view_tag);
                buf.extend_from_slice(&(out.kem_ciphertext.len() as u32).to_le_bytes());
                buf.extend_from_slice(&out.kem_ciphertext);
                buf.extend_from_slice(&out.aead_nonce);
                buf.extend_from_slice(&(out.encrypted_note.len() as u32).to_le_bytes());
                buf.extend_from_slice(&out.encrypted_note);
            }
        }
        buf.extend_from_slice(&self.owner_pk.to_bytes());
        buf.extend_from_slice(&self.randomness.to_bytes());
        buf.extend_from_slice(&(self.extra_data.len() as u32).to_le_bytes());
        buf.extend_from_slice(&self.extra_data);
        buf
    }
}

/// Block header committed by RandomX PoW.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeader {
    pub version: u32,
    pub height: u64,
    pub prev_hash: Hash,
    pub timestamp: i64,
    /// Integer-only ASERT difficulty target (top 128 bits of 256-bit target).
    pub target: u128,
    /// Uniform fee required for every transaction in this block.
    pub uniform_fee: u64,
    /// Merkle root of coinbase + non-witness transaction IDs.
    pub tx_merkle_root: Hash,
    /// Merkle root of transaction STARK witness digests (commits every proof byte under PoW).
    pub witness_merkle_root: Hash,
    /// Mutator Set root after applying this block.
    pub mutator_set_root: Hash,
    /// 256-bit overflow-proof cumulative PoW work up to and including this block.
    pub cumulative_work: U256,
    /// 64-bit PoW nonce.
    pub nonce: u64,
}

impl BlockHeader {
    /// Exact byte length of `pow_preimage()` (4+8+32+8+16+8+32+32+32+32+8 = 212).
    pub const PREIMAGE_LEN: usize = 212;

    /// Serialize header fields for PoW hashing.
    pub fn pow_preimage(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(Self::PREIMAGE_LEN);
        buf.extend_from_slice(&self.version.to_le_bytes());
        buf.extend_from_slice(&self.height.to_le_bytes());
        buf.extend_from_slice(self.prev_hash.as_bytes());
        buf.extend_from_slice(&self.timestamp.to_le_bytes());
        buf.extend_from_slice(&self.target.to_le_bytes());
        buf.extend_from_slice(&self.uniform_fee.to_le_bytes());
        buf.extend_from_slice(self.tx_merkle_root.as_bytes());
        buf.extend_from_slice(self.witness_merkle_root.as_bytes());
        buf.extend_from_slice(self.mutator_set_root.as_bytes());
        buf.extend_from_slice(&self.cumulative_work.to_le_bytes());
        buf.extend_from_slice(&self.nonce.to_le_bytes());
        debug_assert_eq!(buf.len(), Self::PREIMAGE_LEN);
        buf
    }

    /// Canonical header hash (BLAKE3 over header preimage; PoW validity uses RandomX hash).
    pub fn hash(&self) -> Hash {
        Hash::blake3_domain(b"SKERV_HEADER_V1", &self.pow_preimage())
    }
}

/// Full Skerv block.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    pub header: BlockHeader,
    pub coinbase: CoinbaseTx,
    pub transactions: Vec<Transaction>,
}

impl Block {
    /// Compute the transaction Merkle root over canonical coinbase + all transaction IDs.
    pub fn compute_tx_merkle_root(coinbase: &CoinbaseTx, txs: &[Transaction]) -> Hash {
        let cb_bytes = coinbase.canonical_bytes();
        let mut leaves = Vec::with_capacity(1 + txs.len());
        leaves.push(Hash::blake3_domain(b"SKERV_COINBASE_V1", &cb_bytes));
        for tx in txs {
            leaves.push(tx.txid());
        }
        merkle_root(&leaves)
    }

    /// Compute the witness Merkle root committing every byte of every transaction's `stark_proof`.
    pub fn compute_witness_merkle_root(txs: &[Transaction]) -> Hash {
        if txs.is_empty() {
            return Hash::ZERO;
        }
        let leaves: Vec<Hash> = txs.iter().map(|tx| tx.witness_hash()).collect();
        merkle_root(&leaves)
    }

    /// Deterministic witness-independent block weight used to compute the next block's
    /// `uniform_fee`. Immune to STARK proof length randomness, varint malleability, and pruning.
    pub fn consensus_weight_bytes(&self) -> usize {
        BlockHeader::PREIMAGE_LEN
            .saturating_add(self.coinbase.canonical_bytes().len())
            .saturating_add(
                self.transactions
                    .len()
                    .saturating_mul(crate::constants::CONSENSUS_TX_WEIGHT_BYTES),
            )
    }

    /// Serialized wire block size in bytes (returns `usize::MAX` on encoding error).
    pub fn serialized_size(&self) -> usize {
        bincode::serde::encode_to_vec(self, bincode::config::standard())
            .map(|v| v.len())
            .unwrap_or(usize::MAX)
    }

    /// Strip STARK proofs from all transactions for archival storage while retaining
    /// ML-KEM-1024 ciphertexts and view tags.
    pub fn pruned_for_archive(&self) -> Self {
        Self {
            header: self.header.clone(),
            coinbase: self.coinbase.clone(),
            transactions: self
                .transactions
                .iter()
                .map(|tx| tx.pruned_for_archive())
                .collect(),
        }
    }
}

/// Hardened domain-separated binary BLAKE3 Merkle root immune to Bitcoin CVE-2012-2459
/// (duplicate-last-leaf mutation) and second-preimage attacks:
/// - Every leaf is domain-hashed with `SKERV_MERKLE_LEAF_V2`.
/// - Internal pairs are hashed with `SKERV_MERKLE_NODE_V2`.
/// - Odd trailing nodes are NEVER duplicated; they are domain-promoted with `SKERV_MERKLE_ODD_V2`.
/// - Final root commits explicitly to `leaves.len()` under `SKERV_MERKLE_ROOT_V2`.
pub fn merkle_root(leaves: &[Hash]) -> Hash {
    if leaves.is_empty() {
        return Hash::ZERO;
    }
    let mut level: Vec<Hash> = leaves
        .iter()
        .map(|l| Hash::blake3_domain(b"SKERV_MERKLE_LEAF_V2", l.as_bytes()))
        .collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity((level.len() + 1) / 2);
        for pair in level.chunks(2) {
            if pair.len() == 2 {
                let mut hasher = blake3::Hasher::new();
                hasher.update(b"SKERV_MERKLE_NODE_V2");
                hasher.update(pair[0].as_bytes());
                hasher.update(pair[1].as_bytes());
                next.push(Hash(*hasher.finalize().as_bytes()));
            } else {
                next.push(Hash::blake3_domain(b"SKERV_MERKLE_ODD_V2", pair[0].as_bytes()));
            }
        }
        level = next;
    }
    let mut final_hasher = blake3::Hasher::new();
    final_hasher.update(b"SKERV_MERKLE_ROOT_V2");
    final_hasher.update(&(leaves.len() as u64).to_le_bytes());
    final_hasher.update(level[0].as_bytes());
    Hash(*final_hasher.finalize().as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_merkle_root_immune_to_cve_2012_2459() {
        let a = Hash::blake3(b"tx_a");
        let b = Hash::blake3(b"tx_b");
        let c = Hash::blake3(b"tx_c");
        // Bitcoin CVE-2012-2459: [a, b, c] vs [a, b, c, c] MUST produce distinct roots!
        assert_ne!(merkle_root(&[a, b, c]), merkle_root(&[a, b, c, c]));
        // Single-leaf vs duplicated leaf MUST also differ!
        assert_ne!(merkle_root(&[a]), merkle_root(&[a, a]));
    }
}
