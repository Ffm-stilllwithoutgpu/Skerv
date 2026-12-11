#![recursion_limit = "4096"]
//! Post-quantum stealth addressing, Depth-31 commitment tree (`MutatorSet`),
//! and Triton VM (`9.1.0`) 160-bit zero-knowledge STARK transaction proofs.

pub mod mutator_set;
pub mod stark;
pub mod stealth;
pub mod zk_primitives;

pub use mutator_set::{
    AnchorWindow, AoclAuthPath, AoclFrontier, LocalAoclTree, MutatorSet, MutatorSetError,
    NullifierAcc,
};
pub use stark::{
    NoteWitness, StarkError, StarkProof, StarkProver, StarkVerifier, TxPublicInputs, TxWitness,
};
pub use stealth::{
    NotePlaintext, StealthAddress, StealthError, StealthScanner, StealthViewKeys,
    StealthWalletKeys, MLKEM1024_CT_LEN, MLKEM1024_EK_LEN, NOTE_CIPHERTEXT_FIXED_LEN,
};
pub use zk_primitives::{
    bytes40_to_canonical_digest, bytes40_to_canonical_zk, digest_to_zk, payload_hash_to_bfes,
    zk_dummy_nullifier, zk_note_commitment, zk_owner_pk, zk_real_nullifier, zk_spend_root,
    zk_to_digest, AOCL_TREE_DEPTH,
};
