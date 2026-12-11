//! Canonical field/word conversions and in-circuit cryptographic hash primitives
//! shared across Skerv stealth addresses, the Depth-40 AOCL Merkle tree, and
//! the Miden VM BLAKE3-256 ZK-STARK transaction circuit (`SKERV_TX_PROGRAM_V2`).

use miden_crypto::hash::eidos::Eidos;
use miden_vm::{processor::Felt, Word};
use skerv_core::Hash;

/// Depth of the Append-Only Commitment List Merkle tree (`2^40 = 1,099,511,627,776` notes =
/// ~40,000 years of continuous full 4 MiB blocks).
pub const AOCL_TREE_DEPTH: u8 = 40;

/// Domain separators inside the Miden VM transaction circuit.
pub const DOM_SPEND_ROOT: [u64; 4] = [1, 0, 0, 0];
pub const DOM_NULLIFIER: [u64; 4] = [3, 0, 0, 0];
pub const DOM_DUMMY_NULL: [u64; 4] = [4, 0, 0, 0];

/// Construct a Miden `Word` from 4 canonical u64 values (`< Goldilocks modulus`).
#[inline]
pub fn word_from_u64s(vals: [u64; 4]) -> Word {
    Word::new([
        Felt::new_unchecked(vals[0]),
        Felt::new_unchecked(vals[1]),
        Felt::new_unchecked(vals[2]),
        Felt::new_unchecked(vals[3]),
    ])
}

/// Convert a 32-byte secret/blinding value into a canonical Miden `Word` (252 bits of
/// cryptographic entropy — masks the MSB of each 64-bit limb so every limb is strictly
/// `< 2^63 < Goldilocks prime`, guaranteeing a 100% lossless bijection with `word_to_hash`).
pub fn bytes_to_canonical_word(bytes: &[u8; 32]) -> Word {
    let mut vals = [0u64; 4];
    for i in 0..4 {
        let raw = u64::from_le_bytes(bytes[i * 8..(i + 1) * 8].try_into().unwrap());
        vals[i] = raw & 0x7FFF_FFFF_FFFF_FFFF;
    }
    word_from_u64s(vals)
}

/// Canonical serialization of a Miden `Word` (4 Goldilocks elements) to a 32-byte `Hash`.
pub fn word_to_hash(w: Word) -> Hash {
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..(i + 1) * 8].copy_from_slice(&w[i].as_canonical_u64().to_le_bytes());
    }
    Hash(out)
}

/// Strict canonical deserialization of a 32-byte `Hash` into a Miden `Word`.
/// Rejects non-canonical values (`>= Goldilocks prime`) to prevent hash malleability.
pub fn hash_to_word(h: &Hash) -> Option<Word> {
    let mut felts = [Felt::new_unchecked(0); 4];
    for i in 0..4 {
        let v = u64::from_le_bytes(h.0[i * 8..(i + 1) * 8].try_into().unwrap());
        felts[i] = Felt::new(v).ok()?;
    }
    Some(Word::new(felts))
}

#[inline]
pub fn split_u64(v: u64) -> (u64, u64) {
    (v & 0xFFFF_FFFF, v >> 32)
}

/// Exact in-circuit `hdword` hash: `Eidos::hash_elements(A || B)`.
#[inline]
pub fn zk_h2(a: Word, b: Word) -> Word {
    Eidos::hash_elements(&[a[0], a[1], a[2], a[3], b[0], b[1], b[2], b[3]])
}

/// Exact in-circuit Merkle inner-node merge matching Miden VM's `mtree_verify`.
#[inline]
pub fn zk_merkle_merge(left: Word, right: Word) -> Word {
    Eidos::merge(&[left, right])
}

/// Derive public `spend_root = hdword(DOM_SPEND_ROOT, spend_secret)`.
pub fn zk_spend_root(spend_secret: Word) -> Word {
    zk_h2(word_from_u64s(DOM_SPEND_ROOT), spend_secret)
}

/// Derive unlinkable one-time receiving key `owner_pk = hdword(spend_root, one_time_salt)`.
pub fn zk_owner_pk(spend_root: Word, one_time_salt: Word) -> Word {
    zk_h2(spend_root, one_time_salt)
}

/// Compute the canonical in-circuit note commitment:
/// `hdword(hdword([amt_lo, amt_hi, unlock_lo, unlock_hi], owner_pk), randomness)`.
pub fn zk_note_commitment(
    amount: u64,
    unlock_height: u64,
    owner_pk: Word,
    randomness: Word,
) -> Word {
    let (a_lo, a_hi) = split_u64(amount);
    let (u_lo, u_hi) = split_u64(unlock_height);
    let meta = word_from_u64s([a_lo, a_hi, u_lo, u_hi]);
    zk_h2(zk_h2(meta, owner_pk), randomness)
}

/// Compute the deterministic anti-double-spend nullifier for a real input note,
/// bound to `aocl_leaf_index` to eliminate Faerie Gold duplicate-commitment burns:
/// `hdword(hdword(DOM_NULLIFIER, hdword(commit, [leaf_lo, leaf_hi, 0, 0])), spend_secret)`.
pub fn zk_real_nullifier(commit: Word, leaf_index: u64, spend_secret: Word) -> Word {
    let (l_lo, l_hi) = split_u64(leaf_index);
    let leaf_w = word_from_u64s([l_lo, l_hi, 0, 0]);
    let bound_commit = zk_h2(commit, leaf_w);
    zk_h2(zk_h2(word_from_u64s(DOM_NULLIFIER), bound_commit), spend_secret)
}

/// Compute a cryptographically indistinguishable nullifier for a zero-value dummy input:
/// `hdword(DOM_DUMMY_NULL, randomness)`.
pub fn zk_dummy_nullifier(randomness: Word) -> Word {
    zk_h2(word_from_u64s(DOM_DUMMY_NULL), randomness)
}

/// Compute the single 256-bit public inputs commitment verified on Miden VM's `StackOutputs`,
/// including `outputs_payload_word` so stealth ciphertexts and view tags are 100% unmalleable.
#[allow(clippy::too_many_arguments)]
pub fn zk_public_inputs_hash(
    anchor_root: Word,
    anchor_height: u64,
    fee: u64,
    null0: Word,
    null1: Word,
    out0: Word,
    out1: Word,
    outputs_payload_word: Word,
) -> Word {
    let (ah_lo, ah_hi) = split_u64(anchor_height);
    let (f_lo, f_hi) = split_u64(fee);
    let meta = word_from_u64s([ah_lo, ah_hi, f_lo, f_hi]);
    let left = zk_h2(zk_h2(anchor_root, meta), zk_h2(null0, null1));
    let right = zk_h2(zk_h2(out0, out1), outputs_payload_word);
    zk_h2(left, right)
}
