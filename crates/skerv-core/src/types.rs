//! Core consensus data structures: blocks, headers, coinbase, and fixed 2-in/2-out transactions.

use crate::constants::{
    MAINNET_MAGIC, TESTNET_MAGIC, TX_INPUT_COUNT, TX_OUTPUT_COUNT,
};
use serde::{Deserialize, Serialize};
use std::fmt;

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
}

/// Node operating mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NodeMode {
    /// Default: stores Mutator Set state, headers, and last 2,048 blocks (prunes old STARK proofs).
    Pruned,
    /// Retains ML-KEM-1024 ciphertexts and view tags indefinitely while pruning historical STARK proofs.
    Archival,
    /// Full node paired with RandomX PoW verification for local miners.
    Miner,
}

/// Serialized stealth output (FIPS 203 NIST Level 5 ML-KEM-1024 ciphertext +
/// 1-byte view tag + Cascaded AES-256-GCM-SIV / XChaCha20-Poly1305 encrypted note).
/// Retained forever by Archival nodes (~1.8 KB per output, ~3.6 KB per 2-out tx).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StealthOutputData {
    /// In-circuit Eidos commitment added to the Depth-40 AOCL Merkle tree.
    pub commitment: Hash,
    /// 1-byte View Tag derived via Dual-Hash (BLAKE3 + SHA3-512) over the ML-KEM-1024 shared secret.
    pub view_tag: u8,
    /// NIST Level 5 ML-KEM-1024 ciphertext (1,568 bytes).
    pub kem_ciphertext: Vec<u8>,
    /// 24-byte outer XChaCha20-Poly1305 nonce (also folds into inner AES-256-GCM-SIV nonce).
    pub aead_nonce: [u8; 24],
    /// Constant-size 144-byte Cascaded Dual-AEAD note ciphertext (`AES-256-GCM-SIV` + `XChaCha20-Poly1305`).
    pub encrypted_note: Vec<u8>,
}

/// Deterministic anti-double-spend nullifier proven in-circuit inside `SKERV_TX_PROGRAM_V1`.
///
/// Zero Bloom-filter saturation: stored in an indexed `redb` B-tree with 0% false positives
/// for eternal operation across billions of transactions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemovalRecordData {
    /// Deterministic 256-bit nullifier derived in-circuit from `(commitment, spend_secret)`
    /// (or indistinguishable dummy nullifier for zero-value padding inputs).
    pub nullifier_commitment: Hash,
}

/// Input entry inside a fixed 2-in / 2-out transaction.
///
/// PRIVACY INVARIANT: Real inputs and zero-value dummy inputs are 100% indistinguishable
/// on-chain — both carry a single 32-byte canonical nullifier commitment proven in-circuit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxInputData {
    pub removal_record: RemovalRecordData,
}

/// Standard Skerv transaction with fixed 2-in / 2-out shape.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transaction {
    /// Protocol version (v1).
    pub version: u16,
    /// Mutator Set root anchor from any of the last 16 blocks.
    pub anchor_root: Hash,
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
        hasher.update(b"SKERV_TXID_V1");
        hasher.update(&self.version.to_le_bytes());
        hasher.update(self.anchor_root.as_bytes());
        hasher.update(&self.anchor_height.to_le_bytes());
        for inp in &self.inputs {
            hasher.update(inp.removal_record.nullifier_commitment.as_bytes());
        }
        for out in &self.outputs {
            hasher.update(out.commitment.as_bytes());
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
    /// `aead_nonce`, `encrypted_note`). Bound directly inside the ZK-STARK public inputs so no
    /// relay peer or miner can mutate ciphertexts or burn recipient funds (100% unmalleable).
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

    /// Serialized size in bytes (used for 2 MB target / 4 MB max block size rules).
    pub fn serialized_size(&self) -> usize {
        bincode::serde::encode_to_vec(self, bincode::config::standard())
            .map(|v| v.len())
            .unwrap_or(0)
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
/// CONSENSUS & PRIVACY INVARIANT:
/// `reward` and `height + COINBASE_MATURITY` are public consensus constants, while `owner_pk`
/// is a fresh unlinkable one-time stealth key derived from an ML-KEM-1024 shared secret.
/// Revealing `(owner_pk, randomness)` allows every node to cryptographically verify that
/// `output.commitment == zk_note_commitment(reward, height + COINBASE_MATURITY, owner_pk, randomness)`
/// (eliminating hidden coinbase inflation) while preserving 100% miner stealth anonymity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoinbaseTx {
    /// Block height (prevents duplicate coinbase commitments).
    pub height: u64,
    /// Block subsidy + mature fee buffer payout.
    pub reward: u64,
    /// Stealth output to the miner (unlock_height = height + COINBASE_MATURITY).
    pub output: Option<StealthOutputData>,
    /// Unlinkable one-time receiving key for consensus commitment opening verification.
    pub owner_pk: Hash,
    /// Canonical blinding factor for consensus commitment opening verification.
    pub randomness: [u8; 32],
    /// Arbitrary extra data (e.g., genesis news headline or miner extra-nonce).
    pub extra_data: Vec<u8>,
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
    /// Merkle root of coinbase + transactions.
    pub tx_merkle_root: Hash,
    /// Mutator Set root after applying this block.
    pub mutator_set_root: Hash,
    /// 256-bit overflow-proof cumulative PoW work up to and including this block.
    pub cumulative_work: U256,
    /// 64-bit PoW nonce.
    pub nonce: u64,
}

impl BlockHeader {
    /// Serialize header fields for PoW hashing.
    pub fn pow_preimage(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(196);
        buf.extend_from_slice(&self.version.to_le_bytes());
        buf.extend_from_slice(&self.height.to_le_bytes());
        buf.extend_from_slice(self.prev_hash.as_bytes());
        buf.extend_from_slice(&self.timestamp.to_le_bytes());
        buf.extend_from_slice(&self.target.to_le_bytes());
        buf.extend_from_slice(&self.uniform_fee.to_le_bytes());
        buf.extend_from_slice(self.tx_merkle_root.as_bytes());
        buf.extend_from_slice(self.mutator_set_root.as_bytes());
        buf.extend_from_slice(&self.cumulative_work.to_le_bytes());
        buf.extend_from_slice(&self.nonce.to_le_bytes());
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
    /// Compute the transaction Merkle root over coinbase + all transactions.
    pub fn compute_tx_merkle_root(coinbase: &CoinbaseTx, txs: &[Transaction]) -> Hash {
        let cb_bytes = bincode::serde::encode_to_vec(coinbase, bincode::config::standard())
            .unwrap_or_default();
        let mut leaves = Vec::with_capacity(1 + txs.len());
        leaves.push(Hash::blake3_domain(b"SKERV_COINBASE_V1", &cb_bytes));
        for tx in txs {
            leaves.push(tx.txid());
        }
        merkle_root(&leaves)
    }

    /// Serialized block size in bytes.
    pub fn serialized_size(&self) -> usize {
        bincode::serde::encode_to_vec(self, bincode::config::standard())
            .map(|v| v.len())
            .unwrap_or(0)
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
