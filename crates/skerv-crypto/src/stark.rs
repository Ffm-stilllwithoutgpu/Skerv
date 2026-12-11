//! Transaction zero-knowledge STARK proof engine using `triton-vm 9.1.0`
//! (Tip5 FRI, **160-bit conjectured security**, formal built-in zero-knowledge
//! via trace column, quotient segment, and FRI batch randomizers).
//!
//! In-circuit checks enforced by `SKERV_TX_PROGRAM`:
//! 1. Branchless Depth-31 Tip5 Merkle membership (`merkle_step` x 31) against `anchor_root`.
//! 2. Hash-based spend ownership (`spend_secret -> spend_root -> owner_pk`).
//! 3. Input note commitment opening from private `(amount, unlock_height, owner_pk, randomness)`.
//! 4. Input maturity (`in.unlock_height <= anchor_height`).
//! 5. Output maturity (`anchor_height + MIN_OUTPUT_UNLOCK_OFFSET <= out.unlock_height`).
//! 6. Deterministic nullifier derivation bound to `aocl_leaf_index` + `nullifier_0 != nullifier_1`.
//! 7. Unsigned range checks (`<= EXACT_MAX_SUPPLY`) + overflow-free value conservation (`in0 + in1 == out0 + out1 + fee`).
//! 8. Output commitment derivation + `out_commit_0 != out_commit_1`.
//! 9. Full 256-bit `outputs_payload_hash` bound via `Claim::input` and `read_io`.

use crate::mutator_set::AoclAuthPath;
use crate::zk_primitives::{
    bytes40_to_canonical_digest, payload_hash_to_bfes, zk_to_digest, AOCL_TREE_DEPTH,
};
use serde::{Deserialize, Serialize};
use skerv_core::{
    Hash, ZkDigest, EXACT_MAX_SUPPLY, MAX_STARK_PROOF_SIZE, MIN_OUTPUT_UNLOCK_OFFSET,
    TX_INPUT_COUNT, TX_OUTPUT_COUNT,
};
use std::sync::OnceLock;
use thiserror::Error;
use triton_vm::prelude::*;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Upper bound on `anchor_height` (`2^60`) guaranteeing `anchor_height + MIN_OUTPUT_UNLOCK_OFFSET`
/// cannot wrap modulo the Goldilocks prime `2^64 - 2^32 + 1`.
const MAX_ANCHOR_HEIGHT: u64 = 1u64 << 60;

/// Leaf-level node offset (`2^31`) for Depth-31 `merkle_step` (`node_index = 2^31 + leaf_index`).
const DEPTH31_NODE_OFFSET: u64 = 1u64 << AOCL_TREE_DEPTH;

/// Proof format version for Triton VM 9.1.0 (160-bit security, formal ZK).
pub const STARK_PROOF_VERSION: u16 = 6;

/// Lazily compiled canonical Triton VM transaction verification program (`SKERV_TX_PROGRAM`).
pub fn skerv_tx_program() -> &'static Program {
    static PROGRAM: OnceLock<Program> = OnceLock::new();
    PROGRAM.get_or_init(|| {
        let merkle_steps_31 = triton_asm![merkle_step; 31];
        triton_program! {
            // 1. Read public inputs from Claim::input into RAM:
            //    ram[0..=4]   = anchor_root
            //    ram[5]       = anchor_height
            //    ram[6]       = fee
            //    ram[10..=14] = pub_nullifier_0
            //    ram[15..=19] = pub_nullifier_1
            //    ram[20..=24] = pub_out_commit_0
            //    ram[25..=29] = pub_out_commit_1
            read_io 5 push 0 write_mem 5 pop 1
            read_io 1 push 5 write_mem 1 pop 1
            read_io 1 push 6 write_mem 1 pop 1
            read_io 5 push 10 write_mem 5 pop 1
            read_io 5 push 15 write_mem 5 pop 1
            read_io 5 push 20 write_mem 5 pop 1
            read_io 5 push 25 write_mem 5 pop 1
            // Read 8 lossless u32 elements of outputs_payload_hash (256 bits)
            read_io 5 pop 5
            read_io 3 pop 3

            // 2. Validate anchor_height <= 2^60 and fee <= EXACT_MAX_SUPPLY
            push 5 read_mem 1 pop 1
            push {MAX_ANCHOR_HEIGHT}
            call assert_u64_le

            push 6 read_mem 1 pop 1
            push {EXACT_MAX_SUPPLY}
            call assert_u64_le

            // Initialize in_sum (ram[40]) = 0, out_sum (ram[41]) = fee
            push 0 push 40 write_mem 1 pop 1
            push 6 read_mem 1 pop 1 push 41 write_mem 1 pop 1

            // 3. Branchlessly verify Input 0 and Input 1 against pub_nullifier_0 and pub_nullifier_1
            call verify_input
            push 14 read_mem 5 pop 1 assert_vector pop 5

            call verify_input
            push 19 read_mem 5 pop 1 assert_vector pop 5

            // 4. Verify Output 0 and Output 1 against pub_out_commit_0 and pub_out_commit_1
            call verify_output
            push 24 read_mem 5 pop 1 assert_vector pop 5

            call verify_output
            push 29 read_mem 5 pop 1 assert_vector pop 5

            // 5. Value conservation: in0 + in1 == out0 + out1 + fee
            push 40 read_mem 1 pop 1
            push 41 read_mem 1 pop 1
            eq assert

            // 6. Distinct nullifiers (nullifier_0 != nullifier_1)
            push 19 read_mem 5 pop 1
            push 14 read_mem 5 pop 1
            call assert_digests_ne

            // 7. Distinct output commitments (out_commit_0 != out_commit_1)
            push 29 read_mem 5 pop 1
            push 24 read_mem 5 pop 1
            call assert_digests_ne

            halt

            // Assert unsigned 64-bit a <= b (for any canonical Goldilocks elements a, b < P).
            // Stack before: _ a b
            // Stack after:  _
            assert_u64_le:
                split
                pick 2
                split
                dup 3
                dup 2
                lt
                swap 4
                pick 2
                eq
                swap 2
                lt
                push 0 eq
                mul
                add
                assert
                return

            // Assert two 5-element Tip5 digests on stack are not equal.
            // Stack before: _ b4 b3 b2 b1 b0 a4 a3 a2 a1 a0
            // Stack after:  _
            assert_digests_ne:
                pick 5 eq place 8
                pick 4 eq place 6
                pick 3 eq place 4
                pick 2 eq place 2
                eq
                mul mul mul mul
                push 0 eq assert
                return

            // Constant-path verification of one input (real or zero-value dummy).
            // Returns selected 5-element nullifier on stack: _ sel4 sel3 sel2 sel1 sel0.
            verify_input:
                // Divine [unlock_height, amount, leaf_index, is_dummy] -> ram[50..=53]
                divine 4 push 50 write_mem 4 pop 1

                // Enforce is_dummy in {0, 1} via is_dummy * (is_dummy - 1) == 0
                push 50 read_mem 1 pop 1
                dup 0 push -1 add mul push 0 eq assert

                // Enforce leaf_index < 2^31 (hi == 0 && lo < 2^31)
                push 51 read_mem 1 pop 1 split
                swap 1 push 0 eq assert
                push {DEPTH31_NODE_OFFSET} swap 1 lt assert

                // Enforce amount <= EXACT_MAX_SUPPLY
                push 52 read_mem 1 pop 1
                push {EXACT_MAX_SUPPLY}
                call assert_u64_le

                // Enforce is_dummy == 1 => amount == 0
                push 50 read_mem 1 pop 1
                push 52 read_mem 1 pop 1
                mul push 0 eq assert

                // Enforce input maturity: unlock_height <= anchor_height
                push 53 read_mem 1 pop 1
                push 5 read_mem 1 pop 1
                call assert_u64_le

                // Accumulate in_sum += amount
                push 40 read_mem 1 pop 1
                push 52 read_mem 1 pop 1
                add push 40 write_mem 1 pop 1

                // Ownership: owner_pk = Tip5(Tip5(DOM_SPEND_ROOT, spend_secret), one_time_salt)
                divine 5                                    // one_time_salt
                divine 5 push 55 write_mem 5 pop 1          // spend_secret -> ram[55..=59]
                push 59 read_mem 5 pop 1
                push 0 push 0 push 0 push 0 push 1
                hash                                        // spend_root
                hash                                        // owner_pk

                // Note commitment: Tip5(Tip5([amount, unlock_height, 0, 0, 0], owner_pk), randomness)
                push 0 push 0 push 0
                push 53 read_mem 1 pop 1
                push 52 read_mem 1 pop 1
                hash                                        // inner
                push 65 write_mem 5 pop 1
                divine 5 push 60 write_mem 5 pop 1          // randomness -> ram[60..=64]
                push 64 read_mem 5 pop 1
                push 69 read_mem 5 pop 1
                hash                                        // in_commit
                push 65 write_mem 5 pop 1

                // Branchless Depth-31 Merkle membership (31 unrolled merkle_steps)
                push 50 read_mem 1 pop 1 push 0 eq          // not_dummy = (is_dummy == 0)
                push 51 read_mem 1 pop 1 addi {DEPTH31_NODE_OFFSET}
                push 69 read_mem 5 pop 1
                {&merkle_steps_31}

                // Stack: _ not_dummy 1 r4 r3 r2 r1 r0
                // Check not_dummy * (r_k - anchor_root[k]) == 0 for k = 0..5
                push 0 read_mem 1 pop 1 push -1 mul add dup 6 mul push 0 eq assert
                push 1 read_mem 1 pop 1 push -1 mul add dup 5 mul push 0 eq assert
                push 2 read_mem 1 pop 1 push -1 mul add dup 4 mul push 0 eq assert
                push 3 read_mem 1 pop 1 push -1 mul add dup 3 mul push 0 eq assert
                push 4 read_mem 1 pop 1 push -1 mul add dup 2 mul push 0 eq assert
                assert pop 1

                // Real nullifier: Tip5(Tip5(DOM_NULLIFIER, Tip5(commit, [leaf_idx,0,0,0,0])), spend_secret)
                push 0 push 0 push 0 push 0
                push 51 read_mem 1 pop 1
                push 69 read_mem 5 pop 1
                hash
                push 0 push 0 push 0 push 0 push 3
                hash
                push 75 write_mem 5 pop 1
                push 59 read_mem 5 pop 1
                push 79 read_mem 5 pop 1
                hash
                push 75 write_mem 5 pop 1

                // Dummy nullifier: Tip5(DOM_DUMMY_NULL, randomness)
                push 64 read_mem 5 pop 1
                push 0 push 0 push 0 push 0 push 4
                hash
                push 80 write_mem 5 pop 1

                // Branchless nullifier select: sel_k = real_k + is_dummy * (dummy_k - real_k)
                push 50 read_mem 1 pop 1
                push 79 read_mem 1 pop 1 push 84 read_mem 1 pop 1 dup 1 push -1 mul add dup 2 mul add
                push 78 read_mem 1 pop 1 push 83 read_mem 1 pop 1 dup 1 push -1 mul add dup 3 mul add
                push 77 read_mem 1 pop 1 push 82 read_mem 1 pop 1 dup 1 push -1 mul add dup 4 mul add
                push 76 read_mem 1 pop 1 push 81 read_mem 1 pop 1 dup 1 push -1 mul add dup 5 mul add
                push 75 read_mem 1 pop 1 push 80 read_mem 1 pop 1 dup 1 push -1 mul add dup 6 mul add
                pick 5 pop 1
                return

            // Verify one output note and return its 5-element commitment on stack.
            verify_output:
                // Divine [unlock_height, amount] -> ram[52]=amount, ram[53]=unlock_height
                divine 2 push 52 write_mem 2 pop 1

                // Enforce amount <= EXACT_MAX_SUPPLY
                push 52 read_mem 1 pop 1
                push {EXACT_MAX_SUPPLY}
                call assert_u64_le

                // Accumulate out_sum += amount
                push 41 read_mem 1 pop 1
                push 52 read_mem 1 pop 1
                add push 41 write_mem 1 pop 1

                // Enforce output maturity: anchor_height + MIN_OUTPUT_UNLOCK_OFFSET <= unlock_height
                push 5 read_mem 1 pop 1
                addi {MIN_OUTPUT_UNLOCK_OFFSET}
                push 53 read_mem 1 pop 1
                call assert_u64_le

                // Output commitment: Tip5(Tip5([amount, unlock_height, 0, 0, 0], owner_pk), randomness)
                divine 5                                    // randomness
                divine 5                                    // owner_pk
                push 0 push 0 push 0
                push 53 read_mem 1 pop 1
                push 52 read_mem 1 pop 1
                hash
                hash
                return
        }
    })
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum StarkError {
    #[error("value conservation violation: inputs ({in_sum}) != outputs + fee ({out_sum})")]
    ValueConservationFailed { in_sum: u128, out_sum: u128 },
    #[error("range proof violation: amount {amount} exceeds max supply {max}")]
    RangeCheckFailed { amount: u64, max: u64 },
    #[error("input maturity violation: unlock_height {unlock_height} > current anchor height {anchor_height}")]
    MaturityViolation {
        unlock_height: u64,
        anchor_height: u64,
    },
    #[error("output maturity violation: unlock_height {unlock_height} < minimum {min_unlock_height}")]
    OutputMaturityViolation {
        unlock_height: u64,
        min_unlock_height: u64,
    },
    #[error("non-canonical field element in public inputs")]
    NonCanonicalPublicInputs,
    #[error("STARK execution or proving failed: {0}")]
    ProvingFailed(String),
    #[error("invalid or tampered STARK proof")]
    InvalidProof,
    #[error("proof serialization error")]
    SerializationError,
}

/// Private witness for a single input or output note (zeroized on drop).
#[derive(Clone, Debug, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct NoteWitness {
    #[zeroize(skip)]
    pub is_dummy: bool,
    pub amount: u64,
    pub unlock_height: u64,
    pub randomness: ZkDigest,
    #[zeroize(skip)]
    pub owner_pk: ZkDigest,
    /// Master canonical spend secret (proven in-circuit for real inputs).
    pub spend_secret: ZkDigest,
    /// Stealth one-time salt used to derive `owner_pk` from `spend_root`.
    pub one_time_salt: ZkDigest,
    /// Leaf index in the Depth-31 commitment tree (for real inputs).
    pub aocl_leaf_index: u64,
}

impl NoteWitness {
    /// Construct a zero-value dummy input witness using canonical `dummy_randomness`.
    pub fn dummy_with_randomness(dummy_randomness: ZkDigest) -> Self {
        Self {
            is_dummy: true,
            amount: 0,
            unlock_height: 0,
            randomness: dummy_randomness,
            owner_pk: ZkDigest::ZERO,
            spend_secret: ZkDigest::ZERO,
            one_time_salt: ZkDigest::ZERO,
            aocl_leaf_index: 0,
        }
    }
}

/// Public inputs cryptographically bound in Triton VM's `Claim::input`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxPublicInputs {
    pub anchor_root: ZkDigest,
    pub anchor_height: u64,
    pub nullifier_commitments: [ZkDigest; TX_INPUT_COUNT],
    pub output_commitments: [ZkDigest; TX_OUTPUT_COUNT],
    /// BLAKE3 digest over all output ML-KEM-1024 ciphertexts, view tags, nonces, and encrypted notes.
    pub outputs_payload_hash: Hash,
    pub fee: u64,
}

fn push_digest_rev(buf: &mut Vec<BFieldElement>, d: Digest) {
    buf.extend_from_slice(&d.reversed().values());
}

impl TxPublicInputs {
    /// Build the canonical Triton VM `Claim` deterministically from public transaction fields.
    pub fn to_claim(&self) -> Result<Claim, StarkError> {
        if self.anchor_height > MAX_ANCHOR_HEIGHT || self.fee > EXACT_MAX_SUPPLY {
            return Err(StarkError::NonCanonicalPublicInputs);
        }
        let anchor_d = zk_to_digest(&self.anchor_root).ok_or(StarkError::NonCanonicalPublicInputs)?;
        let n0 = zk_to_digest(&self.nullifier_commitments[0])
            .ok_or(StarkError::NonCanonicalPublicInputs)?;
        let n1 = zk_to_digest(&self.nullifier_commitments[1])
            .ok_or(StarkError::NonCanonicalPublicInputs)?;
        let o0 = zk_to_digest(&self.output_commitments[0])
            .ok_or(StarkError::NonCanonicalPublicInputs)?;
        let o1 = zk_to_digest(&self.output_commitments[1])
            .ok_or(StarkError::NonCanonicalPublicInputs)?;

        let mut pub_tokens = Vec::with_capacity(35);
        push_digest_rev(&mut pub_tokens, anchor_d);
        pub_tokens.push(BFieldElement::new(self.anchor_height));
        pub_tokens.push(BFieldElement::new(self.fee));
        push_digest_rev(&mut pub_tokens, n0);
        push_digest_rev(&mut pub_tokens, n1);
        push_digest_rev(&mut pub_tokens, o0);
        push_digest_rev(&mut pub_tokens, o1);
        pub_tokens.extend_from_slice(&payload_hash_to_bfes(&self.outputs_payload_hash));

        Ok(Claim::about_program(skerv_tx_program()).with_input(pub_tokens))
    }
}

/// Complete private witness for a 2-in / 2-out transaction (zeroized on drop).
#[derive(Clone, Debug, Zeroize, ZeroizeOnDrop)]
pub struct TxWitness {
    pub inputs: [NoteWitness; TX_INPUT_COUNT],
    pub outputs: [NoteWitness; TX_OUTPUT_COUNT],
    pub fee: u64,
}

/// Serialized Triton VM 9.1.0 zero-knowledge STARK proof (160-bit conjectured security).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StarkProof {
    pub version: u16,
    /// Canonical 8-byte little-endian Goldilocks encoding of `triton_vm::Proof`.
    pub triton_proof: Vec<u8>,
}

fn encode_triton_proof(proof: &Proof) -> Vec<u8> {
    let mut out = Vec::with_capacity(proof.0.len() * 8);
    for elem in &proof.0 {
        out.extend_from_slice(&elem.value().to_le_bytes());
    }
    out
}

fn decode_triton_proof(bytes: &[u8]) -> Result<Proof, StarkError> {
    if bytes.is_empty() || bytes.len() > MAX_STARK_PROOF_SIZE || bytes.len() % 8 != 0 {
        return Err(StarkError::InvalidProof);
    }
    let mut elems = Vec::with_capacity(bytes.len() / 8);
    for chunk in bytes.chunks_exact(8) {
        let v = u64::from_le_bytes(chunk.try_into().unwrap());
        if v >= BFieldElement::P {
            return Err(StarkError::InvalidProof);
        }
        elems.push(BFieldElement::new(v));
    }
    Ok(Proof(elems))
}

impl StarkProof {
    pub fn to_bytes(&self) -> Result<Vec<u8>, StarkError> {
        bincode::serde::encode_to_vec(self, bincode::config::standard())
            .map_err(|_| StarkError::SerializationError)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, StarkError> {
        if bytes.len() > MAX_STARK_PROOF_SIZE {
            return Err(StarkError::InvalidProof);
        }
        let cfg = bincode::config::standard().with_limit::<MAX_STARK_PROOF_SIZE>();
        let (proof, read): (Self, usize) =
            bincode::serde::decode_from_slice(bytes, cfg).map_err(|_| StarkError::InvalidProof)?;
        if read != bytes.len() || proof.triton_proof.len() > MAX_STARK_PROOF_SIZE {
            return Err(StarkError::InvalidProof);
        }
        Ok(proof)
    }
}

fn random_digest() -> Result<Digest, StarkError> {
    let mut raw = [0u8; 40];
    getrandom::fill(&mut raw).map_err(|_| StarkError::ProvingFailed("OS CSPRNG failure".into()))?;
    let d = bytes40_to_canonical_digest(&raw);
    raw.zeroize();
    Ok(d)
}

fn random_u31() -> Result<u64, StarkError> {
    let mut buf = [0u8; 4];
    getrandom::fill(&mut buf).map_err(|_| StarkError::ProvingFailed("OS CSPRNG failure".into()))?;
    Ok((u32::from_le_bytes(buf) & 0x7FFF_FFFF) as u64)
}

pub struct StarkProver;
pub struct StarkVerifier;

impl StarkProver {
    /// Execute `SKERV_TX_PROGRAM` inside Triton VM `9.1.0` (`Stark::default()` = 160-bit security,
    /// formal cryptographic zero-knowledge) to prove a 2-in / 2-out transaction.
    pub fn prove(
        public_inputs: &TxPublicInputs,
        witness: &TxWitness,
        input_auth_paths: [Option<AoclAuthPath>; TX_INPUT_COUNT],
    ) -> Result<StarkProof, StarkError> {
        if public_inputs.anchor_height > MAX_ANCHOR_HEIGHT {
            return Err(StarkError::NonCanonicalPublicInputs);
        }
        for inp in &witness.inputs {
            if inp.is_dummy && inp.amount != 0 {
                return Err(StarkError::RangeCheckFailed {
                    amount: inp.amount,
                    max: 0,
                });
            }
            if inp.amount > EXACT_MAX_SUPPLY {
                return Err(StarkError::RangeCheckFailed {
                    amount: inp.amount,
                    max: EXACT_MAX_SUPPLY,
                });
            }
            if !inp.is_dummy && inp.unlock_height > public_inputs.anchor_height {
                return Err(StarkError::MaturityViolation {
                    unlock_height: inp.unlock_height,
                    anchor_height: public_inputs.anchor_height,
                });
            }
            if !inp.is_dummy && inp.aocl_leaf_index >= DEPTH31_NODE_OFFSET {
                return Err(StarkError::ProvingFailed(
                    "input leaf index exceeds Depth-31 capacity".into(),
                ));
            }
        }
        let min_out_unlock = public_inputs
            .anchor_height
            .saturating_add(MIN_OUTPUT_UNLOCK_OFFSET);
        for out in &witness.outputs {
            if out.amount > EXACT_MAX_SUPPLY {
                return Err(StarkError::RangeCheckFailed {
                    amount: out.amount,
                    max: EXACT_MAX_SUPPLY,
                });
            }
            if out.unlock_height < min_out_unlock {
                return Err(StarkError::OutputMaturityViolation {
                    unlock_height: out.unlock_height,
                    min_unlock_height: min_out_unlock,
                });
            }
        }
        if witness.fee > EXACT_MAX_SUPPLY || witness.fee != public_inputs.fee {
            return Err(StarkError::RangeCheckFailed {
                amount: witness.fee,
                max: EXACT_MAX_SUPPLY,
            });
        }
        let in_sum = (witness.inputs[0].amount as u128) + (witness.inputs[1].amount as u128);
        let out_sum = (witness.outputs[0].amount as u128)
            + (witness.outputs[1].amount as u128)
            + (witness.fee as u128);
        if in_sum != out_sum {
            return Err(StarkError::ValueConservationFailed { in_sum, out_sum });
        }

        let claim = public_inputs.to_claim()?;
        let mut secret_tokens: Vec<BFieldElement> = Vec::with_capacity(64);
        let mut secret_digests: Vec<Digest> = Vec::with_capacity((AOCL_TREE_DEPTH as usize) * 2);

        // Populate secret input witnesses and Depth-31 Merkle sibling digests
        for (inp, path_opt) in witness.inputs.iter().zip(input_auth_paths.into_iter()) {
            if inp.is_dummy {
                let dummy_idx = random_u31()?;
                secret_tokens.push(BFieldElement::new(0)); // unlock_height
                secret_tokens.push(BFieldElement::new(0)); // amount
                secret_tokens.push(BFieldElement::new(dummy_idx)); // leaf_index
                secret_tokens.push(BFieldElement::new(1)); // is_dummy = 1

                let dummy_salt = random_digest()?;
                let dummy_sk = random_digest()?;
                let dummy_rand = zk_to_digest(&inp.randomness)
                    .ok_or_else(|| StarkError::ProvingFailed("non-canonical dummy randomness".into()))?;
                push_digest_rev(&mut secret_tokens, dummy_salt);
                push_digest_rev(&mut secret_tokens, dummy_sk);
                push_digest_rev(&mut secret_tokens, dummy_rand);

                for _ in 0..AOCL_TREE_DEPTH {
                    secret_digests.push(random_digest()?);
                }
            } else {
                let path = path_opt.ok_or_else(|| {
                    StarkError::ProvingFailed("missing Depth-31 auth path for real input".into())
                })?;
                if path.len() != AOCL_TREE_DEPTH as usize {
                    return Err(StarkError::ProvingFailed(
                        "invalid Depth-31 auth path length".into(),
                    ));
                }
                secret_tokens.push(BFieldElement::new(inp.unlock_height));
                secret_tokens.push(BFieldElement::new(inp.amount));
                secret_tokens.push(BFieldElement::new(inp.aocl_leaf_index));
                secret_tokens.push(BFieldElement::new(0)); // is_dummy = 0

                let salt_d = zk_to_digest(&inp.one_time_salt)
                    .ok_or_else(|| StarkError::ProvingFailed("non-canonical one_time_salt".into()))?;
                let sk_d = zk_to_digest(&inp.spend_secret)
                    .ok_or_else(|| StarkError::ProvingFailed("non-canonical spend_secret".into()))?;
                let rand_d = zk_to_digest(&inp.randomness)
                    .ok_or_else(|| StarkError::ProvingFailed("non-canonical input randomness".into()))?;
                push_digest_rev(&mut secret_tokens, salt_d);
                push_digest_rev(&mut secret_tokens, sk_d);
                push_digest_rev(&mut secret_tokens, rand_d);

                for sib in &path {
                    let sib_d = zk_to_digest(sib)
                        .ok_or_else(|| StarkError::ProvingFailed("non-canonical auth sibling".into()))?;
                    secret_digests.push(sib_d);
                }
            }
        }

        // Populate secret output witnesses
        for out in &witness.outputs {
            secret_tokens.push(BFieldElement::new(out.unlock_height));
            secret_tokens.push(BFieldElement::new(out.amount));
            let rand_d = zk_to_digest(&out.randomness)
                .ok_or_else(|| StarkError::ProvingFailed("non-canonical output randomness".into()))?;
            let pk_d = zk_to_digest(&out.owner_pk)
                .ok_or_else(|| StarkError::ProvingFailed("non-canonical output owner_pk".into()))?;
            push_digest_rev(&mut secret_tokens, rand_d);
            push_digest_rev(&mut secret_tokens, pk_d);
        }

        let non_determinism =
            NonDeterminism::new(secret_tokens.clone()).with_digests(secret_digests.clone());

        // Scrub temporary secret witness buffers from heap memory
        for elem in &mut secret_tokens {
            // SAFETY: `elem` is a valid mutable reference to an initialized `BFieldElement`.
            unsafe {
                std::ptr::write_volatile(elem, BFieldElement::new(0));
            }
        }
        for dig in &mut secret_digests {
            // SAFETY: `dig` is a valid mutable reference to an initialized `Digest`.
            unsafe {
                std::ptr::write_volatile(dig, Digest::default());
            }
        }

        let stark = Stark::default();
        debug_assert!(stark.security_level >= 160);
        let program = skerv_tx_program().clone();
        let proof = triton_vm::prove(stark, &claim, program, non_determinism)
            .map_err(|e| StarkError::ProvingFailed(format!("Triton VM proving failed: {e}")))?;

        let triton_proof = encode_triton_proof(&proof);
        if triton_proof.len() > MAX_STARK_PROOF_SIZE {
            return Err(StarkError::ProvingFailed(format!(
                "generated proof ({} bytes) exceeds MAX_STARK_PROOF_SIZE ({MAX_STARK_PROOF_SIZE})",
                triton_proof.len()
            )));
        }

        Ok(StarkProof {
            version: STARK_PROOF_VERSION,
            triton_proof,
        })
    }
}

impl StarkVerifier {
    /// Verify a Triton VM 9.1.0 160-bit zero-knowledge STARK proof against `SKERV_TX_PROGRAM`
    /// and `public_inputs`.
    pub fn verify(
        public_inputs: &TxPublicInputs,
        proof: &StarkProof,
    ) -> Result<(), StarkError> {
        if proof.version != STARK_PROOF_VERSION || proof.triton_proof.len() > MAX_STARK_PROOF_SIZE {
            return Err(StarkError::InvalidProof);
        }
        if public_inputs.fee > EXACT_MAX_SUPPLY {
            return Err(StarkError::RangeCheckFailed {
                amount: public_inputs.fee,
                max: EXACT_MAX_SUPPLY,
            });
        }

        let claim = public_inputs.to_claim()?;
        let triton_proof = decode_triton_proof(&proof.triton_proof)?;
        let stark = Stark::default();
        debug_assert!(stark.security_level >= 160);

        stark
            .verify(&claim, &triton_proof)
            .map_err(|_| StarkError::InvalidProof)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mutator_set::{LocalAoclTree, MutatorSet, NullifierAcc};
    use crate::stealth::StealthWalletKeys;
    use crate::zk_primitives::bytes40_to_canonical_zk;
    use skerv_core::{Transaction, FEE_FLOOR};

    #[test]
    fn test_stark_tx_proof_and_tamper_rejection() {
        let alice = StealthWalletKeys::from_master_seed(b"alice-full-stark-seed-material-32");
        let bob = StealthWalletKeys::from_master_seed(b"bob-full-stark-seed-material-32!!");
        let alice_addr = alice.public_address();
        let bob_addr = bob.public_address();

        let (cb_out, cb_note, cb_owner_pk) =
            alice_addr.create_stealth_output(1_000_000, 10).unwrap();

        let mut ms = MutatorSet::new();
        let mut local_tree = LocalAoclTree::new();
        let leaf_idx = ms.add_commitment(cb_out.commitment);
        assert_eq!(leaf_idx, local_tree.append(cb_out.commitment));
        ms.commit_block_root(10);
        assert_eq!(ms.aocl_root(), local_tree.root());

        let anchor_root = ms.aocl_root();
        let anchor_height = 20u64;

        let path0 = local_tree.auth_path(leaf_idx).expect("depth-31 auth path");

        let rr0 = NullifierAcc::build_real_removal_record(
            &cb_out.commitment,
            leaf_idx,
            &alice.spend_secret_zk(),
        );
        let (rr1, dummy_rand) = NullifierAcc::build_dummy_removal_record().unwrap();

        let (out0, note0, pk0) = bob_addr
            .create_stealth_output(700_000, anchor_height + MIN_OUTPUT_UNLOCK_OFFSET)
            .unwrap();
        let (out1, note1, pk1) = alice_addr
            .create_stealth_output(
                1_000_000 - 700_000 - FEE_FLOOR,
                anchor_height + MIN_OUTPUT_UNLOCK_OFFSET,
            )
            .unwrap();
        let outputs_payload_hash =
            Transaction::compute_outputs_payload_hash(&[out0.clone(), out1.clone()]);

        let pub_inputs = TxPublicInputs {
            anchor_root,
            anchor_height,
            nullifier_commitments: [rr0.nullifier_commitment, rr1.nullifier_commitment],
            output_commitments: [out0.commitment, out1.commitment],
            outputs_payload_hash,
            fee: FEE_FLOOR,
        };

        let in0_witness = NoteWitness {
            is_dummy: false,
            amount: cb_note.amount,
            unlock_height: cb_note.unlock_height,
            randomness: cb_note.randomness,
            owner_pk: cb_owner_pk,
            spend_secret: alice.spend_secret_zk(),
            one_time_salt: cb_note.one_time_salt,
            aocl_leaf_index: leaf_idx,
        };
        let in1_witness = NoteWitness::dummy_with_randomness(dummy_rand);

        let valid_witness = TxWitness {
            inputs: [in0_witness.clone(), in1_witness.clone()],
            outputs: [
                NoteWitness {
                    is_dummy: false,
                    amount: note0.amount,
                    unlock_height: note0.unlock_height,
                    randomness: note0.randomness,
                    owner_pk: pk0,
                    spend_secret: ZkDigest::ZERO,
                    one_time_salt: note0.one_time_salt,
                    aocl_leaf_index: 0,
                },
                NoteWitness {
                    is_dummy: false,
                    amount: note1.amount,
                    unlock_height: note1.unlock_height,
                    randomness: note1.randomness,
                    owner_pk: pk1,
                    spend_secret: ZkDigest::ZERO,
                    one_time_salt: note1.one_time_salt,
                    aocl_leaf_index: 0,
                },
            ],
            fee: FEE_FLOOR,
        };

        let proof = StarkProver::prove(&pub_inputs, &valid_witness, [Some(path0.clone()), None])
            .expect("valid Triton VM 160-bit STARK proof");
        StarkVerifier::verify(&pub_inputs, &proof).expect("valid STARK proof must verify");
        let proof_bytes = proof.to_bytes().unwrap();
        assert!(!proof_bytes.is_empty());
        assert!(proof_bytes.len() <= MAX_STARK_PROOF_SIZE);
        let decoded_proof = StarkProof::from_bytes(&proof_bytes).unwrap();
        StarkVerifier::verify(&pub_inputs, &decoded_proof).expect("decoded proof must verify");

        // ATTACK 1: Tamper with fee -> REJECTED
        let mut bad_fee_pub = pub_inputs.clone();
        bad_fee_pub.fee = FEE_FLOOR + 1;
        assert_eq!(
            StarkVerifier::verify(&bad_fee_pub, &proof),
            Err(StarkError::InvalidProof)
        );

        // ATTACK 2: Tamper with anchor_root -> REJECTED
        let mut bad_anchor = pub_inputs.clone();
        bad_anchor.anchor_root = bytes40_to_canonical_zk(&[99u8; 40]);
        assert_eq!(
            StarkVerifier::verify(&bad_anchor, &proof),
            Err(StarkError::InvalidProof)
        );

        // ATTACK 3: Ciphertext malleability (flip 1 bit of ML-KEM ciphertext) -> REJECTED
        let mut mutated_out0 = out0.clone();
        mutated_out0.kem_ciphertext[0] ^= 0x01;
        let mut mutated_pub = pub_inputs.clone();
        mutated_pub.outputs_payload_hash =
            Transaction::compute_outputs_payload_hash(&[mutated_out0, out1.clone()]);
        assert_eq!(
            StarkVerifier::verify(&mutated_pub, &proof),
            Err(StarkError::InvalidProof)
        );

        // ATTACK 4: Theft attempt (Bob tries to spend Alice's coin with Bob's spend_secret) -> REJECTED
        let mut theft_witness = valid_witness.clone();
        theft_witness.inputs[0].spend_secret = bob.spend_secret_zk();
        assert!(StarkProver::prove(&pub_inputs, &theft_witness, [Some(path0.clone()), None]).is_err());

        // ATTACK 5: Fake coin not in Merkle tree (corrupted auth path) -> REJECTED
        let mut bad_path = path0.clone();
        bad_path[0] = bytes40_to_canonical_zk(&[77u8; 40]);
        assert!(StarkProver::prove(&pub_inputs, &valid_witness, [Some(bad_path), None]).is_err());

        // ATTACK 6: Immature input coin (anchor_height < unlock_height) -> REJECTED
        let mut immature_pub = pub_inputs.clone();
        immature_pub.anchor_height = 5;
        assert!(matches!(
            StarkProver::prove(&immature_pub, &valid_witness, [Some(path0.clone()), None]),
            Err(StarkError::MaturityViolation { .. })
        ));

        // ATTACK 7: Output transfer maturity bypass (out.unlock_height < anchor_height + 20) -> REJECTED
        let mut bad_out_unlock = valid_witness.clone();
        bad_out_unlock.outputs[0].unlock_height = anchor_height + MIN_OUTPUT_UNLOCK_OFFSET - 1;
        assert!(matches!(
            StarkProver::prove(&pub_inputs, &bad_out_unlock, [Some(path0.clone()), None]),
            Err(StarkError::OutputMaturityViolation { .. })
        ));

        // ATTACK 8: Hidden inflation (+1 atomic unit) -> REJECTED
        let mut inflated_witness = valid_witness.clone();
        inflated_witness.outputs[0].amount += 1;
        assert!(matches!(
            StarkProver::prove(&pub_inputs, &inflated_witness, [Some(path0), None]),
            Err(StarkError::ValueConservationFailed { .. })
        ));

        // ATTACK 9: Trailing garbage bytes appended to serialized StarkProof -> REJECTED
        let mut bloated_proof_bytes = proof_bytes.clone();
        bloated_proof_bytes.push(0xFF);
        assert_eq!(
            StarkProof::from_bytes(&bloated_proof_bytes),
            Err(StarkError::InvalidProof)
        );
    }
}
