//! Canonical Goldilocks field / Tip5 digest conversions and in-circuit hash primitives
//! shared across stealth addresses, the Depth-31 Append-Only Commitment List (AOCL) tree,
//! and the Triton VM transaction STARK program (`SKERV_TX_PROGRAM`).

use skerv_core::{Hash, ZkDigest};
use triton_vm::prelude::{BFieldElement, Digest, Tip5};

/// Depth of the Append-Only Commitment List (AOCL) Tip5 Merkle tree (`2^31` leaves).
/// Matches Triton VM's native `u32` `merkle_step` node indexing (`node_index = 2^31 + leaf_index`).
pub const AOCL_TREE_DEPTH: u8 = 31;

/// Domain separators inside the Triton VM transaction circuit.
pub const DOM_SPEND_ROOT: [u64; 5] = [1, 0, 0, 0, 0];
pub const DOM_NULLIFIER: [u64; 5] = [3, 0, 0, 0, 0];
pub const DOM_DUMMY_NULL: [u64; 5] = [4, 0, 0, 0, 0];

/// Construct a Tip5 `Digest` from 5 canonical `u64` values (`< BFieldElement::P`).
#[inline]
pub fn digest_from_u64s(vals: [u64; 5]) -> Digest {
    Digest::new(vals.map(BFieldElement::new))
}

/// Convert a Tip5 `Digest` into its canonical `ZkDigest` (`[u64; 5]`).
#[inline]
pub fn digest_to_zk(d: Digest) -> ZkDigest {
    ZkDigest(d.values().map(|e| e.value()))
}

/// Strict canonical conversion from `ZkDigest` (`[u64; 5]`) to a Tip5 `Digest`.
/// Rejects any limb `>= BFieldElement::P` to prevent field-representation malleability.
#[inline]
pub fn zk_to_digest(z: &ZkDigest) -> Option<Digest> {
    let mut elems = [BFieldElement::new(0); 5];
    for i in 0..5 {
        if z.0[i] >= BFieldElement::P {
            return None;
        }
        elems[i] = BFieldElement::new(z.0[i]);
    }
    Some(Digest::new(elems))
}

/// Convert 40 random/derived bytes into a canonical Tip5 `Digest` (315 bits of entropy:
/// masks the MSB of each 64-bit limb so every limb is strictly `< 2^63 < BFieldElement::P`,
/// guaranteeing a lossless bijection with `digest_to_zk`).
pub fn bytes40_to_canonical_digest(bytes: &[u8; 40]) -> Digest {
    let mut vals = [0u64; 5];
    for (i, val) in vals.iter_mut().enumerate() {
        let raw = u64::from_le_bytes(bytes[i * 8..(i + 1) * 8].try_into().unwrap());
        *val = raw & 0x7FFF_FFFF_FFFF_FFFF;
    }
    digest_from_u64s(vals)
}

/// Convenience wrapper returning a canonical `ZkDigest` from 40 bytes.
pub fn bytes40_to_canonical_zk(bytes: &[u8; 40]) -> ZkDigest {
    digest_to_zk(bytes40_to_canonical_digest(bytes))
}

/// Lossless 256-bit decomposition of a 32-byte BLAKE3 payload hash into 8 canonical `u32`
/// `BFieldElement`s for `Claim::input`.
pub fn payload_hash_to_bfes(payload_hash: &Hash) -> [BFieldElement; 8] {
    let mut out = [BFieldElement::new(0); 8];
    for (i, elem) in out.iter_mut().enumerate() {
        let limb = u32::from_le_bytes(payload_hash.0[i * 4..(i + 1) * 4].try_into().unwrap());
        *elem = BFieldElement::new(limb as u64);
    }
    out
}

/// Exact in-circuit Tip5 fixed-length pair hash matching Triton VM's `hash` instruction.
#[inline]
pub fn zk_h2(left: Digest, right: Digest) -> Digest {
    Tip5::hash_pair(left, right)
}

/// Exact in-circuit Merkle inner-node merge matching Triton VM's `merkle_step` instruction.
#[inline]
pub fn zk_merkle_merge(left: Digest, right: Digest) -> Digest {
    Tip5::hash_pair(left, right)
}

/// Derive public `spend_root = Tip5::hash_pair(DOM_SPEND_ROOT, spend_secret)`.
pub fn zk_spend_root(spend_secret: Digest) -> Digest {
    zk_h2(digest_from_u64s(DOM_SPEND_ROOT), spend_secret)
}

/// Derive unlinkable one-time receiving key `owner_pk = Tip5::hash_pair(spend_root, one_time_salt)`.
pub fn zk_owner_pk(spend_root: Digest, one_time_salt: Digest) -> Digest {
    zk_h2(spend_root, one_time_salt)
}

/// Compute the canonical in-circuit note commitment:
/// `Tip5::hash_pair(Tip5::hash_pair([amount, unlock_height, 0, 0, 0], owner_pk), randomness)`.
pub fn zk_note_commitment(
    amount: u64,
    unlock_height: u64,
    owner_pk: Digest,
    randomness: Digest,
) -> Digest {
    let meta = digest_from_u64s([amount, unlock_height, 0, 0, 0]);
    zk_h2(zk_h2(meta, owner_pk), randomness)
}

/// Compute the deterministic anti-double-spend nullifier for a real input note,
/// bound to `aocl_leaf_index` to prevent duplicate-commitment replay:
/// `Tip5::hash_pair(Tip5::hash_pair(DOM_NULLIFIER, Tip5::hash_pair(commit, [leaf_index, 0, 0, 0, 0])), spend_secret)`.
pub fn zk_real_nullifier(commit: Digest, leaf_index: u64, spend_secret: Digest) -> Digest {
    let leaf_d = digest_from_u64s([leaf_index, 0, 0, 0, 0]);
    let bound_commit = zk_h2(commit, leaf_d);
    zk_h2(zk_h2(digest_from_u64s(DOM_NULLIFIER), bound_commit), spend_secret)
}

/// Compute a dummy nullifier for a zero-value padding input:
/// `Tip5::hash_pair(DOM_DUMMY_NULL, randomness)`.
pub fn zk_dummy_nullifier(randomness: Digest) -> Digest {
    zk_h2(digest_from_u64s(DOM_DUMMY_NULL), randomness)
}
