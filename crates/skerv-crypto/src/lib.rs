//! Post-quantum cryptography, O(1)-RAM Depth-40 AOCL Mutator Set, and full-soundness
//! Miden VM BLAKE3-256 FRI ZK-STARK proof engine.

pub mod mutator_set;
pub mod stark;
pub mod stealth;
pub mod zk_primitives;

pub use mutator_set::{
    AnchorWindow, AoclFrontier, LocalAoclTree, MutatorSet, MutatorSetError, NullifierAcc,
};
pub use stark::{
    NoteWitness, StarkError, StarkProof, StarkProver, StarkVerifier, TxPublicInputs, TxWitness,
};
pub use stealth::{
    NotePlaintext, StealthAddress, StealthError, StealthScanner, StealthViewKeys,
    StealthWalletKeys, HQC256_CT_LEN, HQC256_EK_LEN, HYBRID_KEM_CT_LEN, HYBRID_KEM_EK_LEN,
    MLKEM1024_CT_LEN, MLKEM1024_EK_LEN, NOTE_CIPHERTEXT_FIXED_LEN,
};
pub use zk_primitives::{
    bytes_to_canonical_word, hash_to_word, word_to_hash, zk_dummy_nullifier, zk_note_commitment,
    zk_owner_pk, zk_public_inputs_hash, zk_real_nullifier, zk_spend_root, AOCL_TREE_DEPTH,
};
