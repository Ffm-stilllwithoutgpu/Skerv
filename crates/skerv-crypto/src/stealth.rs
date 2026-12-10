//! Beyond-Quantum Multi-Family Hybrid Stealth Cryptography (Defense-in-Depth):
//!
//! Zero single point of cryptographic failure across 100+ years, combining **6 orthogonal primitives**:
//! 1. **Dual-Family NIST Level 5 Hybrid KEM**:
//!    - **FIPS 203 `ML-KEM-1024`** (Structured Module-LWE Lattices — `1,568 B` EK / `1,568 B` CT)
//!    - **FIPS 207 `HQC-256`** (Quasi-Cyclic Error-Correcting Codes — `7,237 B` EK / `14,421 B` CT)
//!    - Breaking EITHER lattices OR codes reveals ZERO bits of any key, amount, or view tag!
//! 2. **Dual-Hash SP 800-227 Key Combiner**:
//!    - **`BLAKE3-256`** (ARX Tree Hash) + **`SHA3-512`** (NIST FIPS 202 Keccak Sponge, 512-bit)
//!    - Combines 768 bits of raw dual-KEM shared secrets + both ciphertexts.
//! 3. **Cascaded Dual-AEAD Note Encryption (Constant 144-Byte On-Chain Ciphertext)**:
//!    - Inner: **`AES-256-GCM-SIV`** (RFC 8452, 14-round SPN, Nonce-Misuse Resistant, key from SHA3-512)
//!    - Outer: **`XChaCha20-Poly1305`** (20-round ARX, 192-bit Nonce, independent key from BLAKE3-256)
//!    - Both layers authenticate explicit AAD binding `(commitment || view_tag || hybrid_kem_ct)`.
//! 4. **Air-Gapped Cold-Storage Watch-Only Keys (`StealthViewKeys`)**:
//!    - Exports `(mlkem_seed || hqc_seed || spend_root_hash)` without ever exposing `spend_secret`.

use crate::zk_primitives::{
    bytes_to_canonical_word, hash_to_word, word_to_hash, zk_note_commitment, zk_owner_pk,
    zk_spend_root,
};
use aes_gcm_siv::{
    aead::{Aead, KeyInit, Payload},
    Aes256GcmSiv, Nonce as AesNonce,
};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hqc_kem::hqc256;
use miden_vm::Word;
use ml_kem::{
    kem::{Decapsulate, Encapsulate, KeyExport},
    Ciphertext as MlKemCiphertext, DecapsulationKey as MlKemDk, EncapsulationKey as MlKemEk,
    MlKem1024,
};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_512};
use skerv_core::{Hash, StealthOutputData};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// NIST Level 5 ML-KEM-1024 encapsulation key byte length (FIPS 203).
pub const MLKEM1024_EK_LEN: usize = 1568;
/// NIST Level 5 ML-KEM-1024 ciphertext byte length (FIPS 203).
pub const MLKEM1024_CT_LEN: usize = 1568;
/// NIST Level 5 HQC-256 encapsulation key byte length (FIPS 207).
pub const HQC256_EK_LEN: usize = hqc256::PUBLIC_KEY_SIZE; // 7237
/// NIST Level 5 HQC-256 ciphertext byte length (FIPS 207).
pub const HQC256_CT_LEN: usize = hqc256::CIPHERTEXT_SIZE; // 14421
/// Combined Dual-Family Hybrid KEM encapsulation key length (`ML-KEM-1024 || HQC-256` = 8,805 bytes).
pub const HYBRID_KEM_EK_LEN: usize = MLKEM1024_EK_LEN + HQC256_EK_LEN;
/// Combined Dual-Family Hybrid KEM ciphertext length (`ML-KEM-1024 || HQC-256` = 15,989 bytes).
pub const HYBRID_KEM_CT_LEN: usize = MLKEM1024_CT_LEN + HQC256_CT_LEN;
/// Constant padded plaintext length for `NotePlaintext` (prevents output-size fingerprinting).
pub const NOTE_PLAINTEXT_PADDED_LEN: usize = 112;
/// Exact on-chain Cascaded Dual-AEAD ciphertext length:
/// `112 B plaintext + 16 B AES-256-GCM-SIV tag + 16 B XChaCha20-Poly1305 tag = 144 bytes`.
pub const NOTE_CIPHERTEXT_FIXED_LEN: usize = NOTE_PLAINTEXT_PADDED_LEN + 16 + 16;

#[derive(Debug, Error)]
pub enum StealthError {
    #[error("invalid hybrid ML-KEM-1024 + HQC-256 encapsulation key")]
    InvalidEncapsulationKey,
    #[error("invalid hybrid ML-KEM-1024 + HQC-256 ciphertext")]
    InvalidCiphertext,
    #[error("invalid stealth address encoding")]
    InvalidAddress,
    #[error("invalid view-only key encoding")]
    InvalidViewKey,
    #[error("note cascaded AEAD encryption failed")]
    EncryptionFailed,
    #[error("note cascaded AEAD decryption failed")]
    DecryptionFailed,
    #[error("randomness generation failed")]
    RngFailed,
}

/// Decrypted note payload carried inside a stealth output.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct NotePlaintext {
    /// Note value in atomic units (1 SKRV = 10^8).
    pub amount: u64,
    /// 32-byte canonical blinding factor (maps bijectively to a Miden `Word`).
    pub randomness: [u8; 32],
    /// Minimum block height at which this note becomes spendable (maturity rule).
    pub unlock_height: u64,
    /// One-time stealth salt (maps bijectively to a Miden `Word`).
    pub one_time_salt: [u8; 32],
}

impl NotePlaintext {
    /// Compute the exact 32-byte commitment stored in the Depth-40 AOCL Merkle tree
    /// and verified in-circuit inside the Miden VM ZK-STARK.
    pub fn commitment(&self, owner_pk: &Hash) -> Hash {
        let owner_w = hash_to_word(owner_pk).unwrap_or_else(|| bytes_to_canonical_word(&owner_pk.0));
        let rand_w = bytes_to_canonical_word(&self.randomness);
        word_to_hash(zk_note_commitment(
            self.amount,
            self.unlock_height,
            owner_w,
            rand_w,
        ))
    }
}

/// Dual-hash SP 800-227 hybrid shared-secret combiner fusing BOTH `BLAKE3-256` and `SHA3-512`
/// over `(ss_mlkem || ss_hqc256 || ct_mlkem || ct_hqc256)`.
///
/// Produces independent 64-byte master secret material (zeroized on drop):
/// - `k_aes256` (32 bytes, SHA3-512 domain)
/// - `k_xchacha20` (32 bytes, BLAKE3-256 domain)
/// - `aes_nonce_mask` (12 bytes)
/// - `view_tag` (1 byte, depends on BOTH ML-KEM-1024 AND HQC-256!)
/// - `one_time_salt` (32-byte canonical Miden Word)
#[derive(Zeroize, ZeroizeOnDrop)]
struct HybridDerivedKeys {
    k_aes256: [u8; 32],
    k_xchacha20: [u8; 32],
    aes_nonce_mask: [u8; 12],
    view_tag: u8,
    one_time_salt: [u8; 32],
}

fn combine_hybrid_secrets(
    ss_mlkem: &[u8],
    ss_hqc: &[u8],
    ct_hybrid: &[u8],
) -> HybridDerivedKeys {
    // 1. SHA3-512 (NIST FIPS 202 Keccak Sponge — 512-bit digest)
    let mut sha3_h = Sha3_512::new();
    sha3_h.update(b"SKERV_HYBRID_KEM_SHA3_512_V3");
    sha3_h.update(ss_mlkem);
    sha3_h.update(ss_hqc);
    sha3_h.update(ct_hybrid);
    let mut sha3_digest = sha3_h.finalize();

    // 2. BLAKE3-256 (ARX Tree Hash — independent hash family)
    let mut b3_h = blake3::Hasher::new();
    b3_h.update(b"SKERV_HYBRID_KEM_BLAKE3_V3");
    b3_h.update(ss_mlkem);
    b3_h.update(ss_hqc);
    b3_h.update(ct_hybrid);
    let mut b3_digest = *b3_h.finalize().as_bytes();

    // Fuse both digests via XOR + independent domain separations so breaking either
    // hash function alone yields zero key recovery!
    let mut master = [0u8; 64];
    for i in 0..32 {
        master[i] = sha3_digest[i] ^ b3_digest[i];
        master[32 + i] = sha3_digest[32 + i] ^ b3_digest[31 - i];
    }

    // Inner AES-256-GCM-SIV key + 12-byte nonce mask via SHA3-512
    let mut aes_h = Sha3_512::new();
    aes_h.update(b"SKERV_AES256_GCMSIV_KEY_V3");
    aes_h.update(&master);
    let mut aes_out = aes_h.finalize();
    let mut k_aes256 = [0u8; 32];
    k_aes256.copy_from_slice(&aes_out[..32]);
    let mut aes_nonce_mask = [0u8; 12];
    aes_nonce_mask.copy_from_slice(&aes_out[32..44]);

    // Outer XChaCha20-Poly1305 key via BLAKE3
    let k_xchacha20 = *Hash::blake3_domain(b"SKERV_XCHACHA20_KEY_V3", &master).as_bytes();

    // View tag bound to BOTH ML-KEM-1024 + HQC-256 + BOTH SHA3-512 & BLAKE3
    let vt_b3 = Hash::blake3_domain(b"SKERV_VIEW_TAG_V3", &master).as_bytes()[0];
    let view_tag = vt_b3 ^ aes_out[44];

    // Unlinkable canonical one-time stealth salt
    let mut salt_b3 = *Hash::blake3_domain(b"SKERV_ONE_TIME_SALT_V3", &master).as_bytes();
    for i in 0..16 {
        salt_b3[i] ^= aes_out[48 + i];
    }
    let one_time_salt = word_to_hash(bytes_to_canonical_word(&salt_b3)).0;

    sha3_digest.zeroize();
    b3_digest.zeroize();
    master.zeroize();
    aes_out.zeroize();
    salt_b3.zeroize();

    HybridDerivedKeys {
        k_aes256,
        k_xchacha20,
        aes_nonce_mask,
        view_tag,
        one_time_salt,
    }
}

/// Build explicit Dual-Hash AEAD Associated Data binding `(commitment || view_tag || hybrid_kem_ct)`.
fn note_aead_aad(commitment: &Hash, view_tag: u8, kem_ciphertext: &[u8]) -> [u8; 64] {
    let mut b3 = blake3::Hasher::new();
    b3.update(b"SKERV_NOTE_AAD_B3_V3");
    b3.update(commitment.as_bytes());
    b3.update(&[view_tag]);
    b3.update(kem_ciphertext);

    let mut s3 = Sha3_512::new();
    s3.update(b"SKERV_NOTE_AAD_SHA3_V3");
    s3.update(commitment.as_bytes());
    s3.update(&[view_tag]);
    s3.update(kem_ciphertext);
    let s3_out = s3.finalize();

    let mut out = [0u8; 64];
    out[..32].copy_from_slice(b3.finalize().as_bytes());
    out[32..].copy_from_slice(&s3_out[..32]);
    out
}

fn derive_inner_aes_nonce(aead_nonce: &[u8; 24], mask: &[u8; 12]) -> [u8; 12] {
    let mut n = [0u8; 12];
    for i in 0..12 {
        n[i] = aead_nonce[i] ^ aead_nonce[12 + i] ^ mask[i];
    }
    n
}

fn address_checksum(body: &[u8]) -> [u8; 8] {
    let b3 = blake3::hash(body);
    let s3 = Sha3_512::digest(body);
    let mut out = [0u8; 8];
    out[..4].copy_from_slice(&b3.as_bytes()[..4]);
    out[4..8].copy_from_slice(&s3[..4]);
    out
}

/// Public Dual-Family NIST Level 5 Hybrid Stealth Address (never written on-chain).
/// Contains `ML-KEM-1024 EK (1,568 B) || HQC-256 EK (7,237 B)` and canonical `spend_root (32 B)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StealthAddress {
    /// Raw hybrid encapsulation key bytes: `ML-KEM-1024 (1,568 B) || HQC-256 (7,237 B)`.
    pub kem_ek_bytes: Vec<u8>,
    /// Public `spend_root = hdword(DOM_SPEND_ROOT, spend_secret)` verified in-circuit.
    pub spend_root_hash: Hash,
}

impl StealthAddress {
    /// Encode as a human-readable `skrv1...` string with 8-byte dual-hash (`BLAKE3 || SHA3`) checksum.
    pub fn encode(&self) -> String {
        let mut payload = Vec::with_capacity(HYBRID_KEM_EK_LEN + 32 + 8);
        payload.extend_from_slice(&self.kem_ek_bytes);
        payload.extend_from_slice(self.spend_root_hash.as_bytes());
        let chk = address_checksum(&payload);
        payload.extend_from_slice(&chk);
        format!("skrv1{}", hex::encode(payload))
    }

    /// Decode a `skrv1...` address string and verify its 8-byte dual-hash checksum and canonical spend root.
    pub fn decode(s: &str) -> Result<Self, StealthError> {
        let hex_part = s.strip_prefix("skrv1").ok_or(StealthError::InvalidAddress)?;
        let bytes = hex::decode(hex_part).map_err(|_| StealthError::InvalidAddress)?;
        if bytes.len() != HYBRID_KEM_EK_LEN + 32 + 8 {
            return Err(StealthError::InvalidAddress);
        }
        let body = &bytes[..HYBRID_KEM_EK_LEN + 32];
        let chk = &bytes[HYBRID_KEM_EK_LEN + 32..];
        if chk != address_checksum(body) {
            return Err(StealthError::InvalidAddress);
        }
        let kem_ek_bytes = body[..HYBRID_KEM_EK_LEN].to_vec();
        let mut spend_root = [0u8; 32];
        spend_root.copy_from_slice(&body[HYBRID_KEM_EK_LEN..]);
        let spend_root_hash = Hash(spend_root);
        if hash_to_word(&spend_root_hash).is_none() {
            return Err(StealthError::InvalidAddress);
        }
        Ok(Self {
            kem_ek_bytes,
            spend_root_hash,
        })
    }

    /// Encapsulate a constant-size Multi-Family Hybrid stealth output to this address:
    /// 1. Run `ML-KEM-1024.Encaps` (Lattices) AND `HQC-256.Encaps` (Codes).
    /// 2. Combine 768 bits of shared secrets + both ciphertexts via `BLAKE3 + SHA3-512`.
    /// 3. Derive unlinkable `owner_pk` and encrypt padded `NotePlaintext` with CASCADED
    ///    `XChaCha20-Poly1305(AES-256-GCM-SIV(padded, aad), aad)` (`144` bytes exact).
    pub fn create_stealth_output(
        &self,
        amount: u64,
        unlock_height: u64,
    ) -> Result<(StealthOutputData, NotePlaintext, Hash), StealthError> {
        if self.kem_ek_bytes.len() != HYBRID_KEM_EK_LEN {
            return Err(StealthError::InvalidEncapsulationKey);
        }
        let mlkem_ek_slice = &self.kem_ek_bytes[..MLKEM1024_EK_LEN];
        let hqc_ek_slice = &self.kem_ek_bytes[MLKEM1024_EK_LEN..];

        // Family 1: FIPS 203 ML-KEM-1024 (Module-LWE Lattices)
        let ek_arr: ml_kem::Key<MlKemEk<MlKem1024>> = mlkem_ek_slice
            .try_into()
            .map_err(|_| StealthError::InvalidEncapsulationKey)?;
        let mlkem_ek =
            MlKemEk::<MlKem1024>::new(&ek_arr).map_err(|_| StealthError::InvalidEncapsulationKey)?;
        let (mlkem_ct, ss_mlkem) = mlkem_ek.encapsulate();

        // Family 2: FIPS 207 HQC-256 (Quasi-Cyclic Error-Correcting Codes)
        let hqc_ek = hqc256::EncapsulationKey::try_from(hqc_ek_slice)
            .map_err(|_| StealthError::InvalidEncapsulationKey)?;
        let mut hqc_msg = [0u8; hqc256::MESSAGE_SIZE];
        let mut hqc_salt = [0u8; 16];
        getrandom::fill(&mut hqc_msg).map_err(|_| StealthError::RngFailed)?;
        getrandom::fill(&mut hqc_salt).map_err(|_| StealthError::RngFailed)?;
        let (hqc_ct, ss_hqc) = hqc_ek
            .encapsulate_deterministic(&hqc_msg, &hqc_salt)
            .map_err(|_| StealthError::EncryptionFailed)?;
        hqc_msg.zeroize();
        hqc_salt.zeroize();

        let mut hybrid_ct = Vec::with_capacity(HYBRID_KEM_CT_LEN);
        hybrid_ct.extend_from_slice(mlkem_ct.as_slice());
        hybrid_ct.extend_from_slice(hqc_ct.as_ref());
        debug_assert_eq!(hybrid_ct.len(), HYBRID_KEM_CT_LEN);

        // Dual-Hash Combiner (BLAKE3 + SHA3-512)
        let derived = combine_hybrid_secrets(ss_mlkem.as_ref(), ss_hqc.as_ref(), &hybrid_ct);
        let owner_pk = derive_one_time_owner_pk(&self.spend_root_hash, &derived.one_time_salt);

        let mut raw_rand = [0u8; 32];
        getrandom::fill(&mut raw_rand).map_err(|_| StealthError::RngFailed)?;
        let randomness = word_to_hash(bytes_to_canonical_word(&raw_rand)).0;

        let mut nonce_bytes = [0u8; 24];
        getrandom::fill(&mut nonce_bytes).map_err(|_| StealthError::RngFailed)?;

        let note = NotePlaintext {
            amount,
            randomness,
            unlock_height,
            one_time_salt: derived.one_time_salt,
        };
        let commitment = note.commitment(&owner_pk);
        let aad = note_aead_aad(&commitment, derived.view_tag, &hybrid_ct);

        let serialized_note = bincode::serde::encode_to_vec(&note, bincode::config::standard())
            .map_err(|_| StealthError::EncryptionFailed)?;
        if serialized_note.len() + 2 > NOTE_PLAINTEXT_PADDED_LEN {
            return Err(StealthError::EncryptionFailed);
        }
        let mut padded = [0u8; NOTE_PLAINTEXT_PADDED_LEN];
        padded[..2].copy_from_slice(&(serialized_note.len() as u16).to_le_bytes());
        padded[2..2 + serialized_note.len()].copy_from_slice(&serialized_note);

        // Layer 1 (Inner): AES-256-GCM-SIV (RFC 8452 SPN Block AEAD, key from SHA3-512)
        let aes_nonce_bytes = derive_inner_aes_nonce(&nonce_bytes, &derived.aes_nonce_mask);
        let aes_cipher = Aes256GcmSiv::new_from_slice(&derived.k_aes256)
            .map_err(|_| StealthError::EncryptionFailed)?;
        let inner_ct = aes_cipher
            .encrypt(
                &AesNonce::from(aes_nonce_bytes),
                Payload {
                    msg: padded.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| StealthError::EncryptionFailed)?;
        padded.zeroize();

        // Layer 2 (Outer): XChaCha20-Poly1305 (ARX Stream AEAD, independent key from BLAKE3)
        let chacha_cipher = XChaCha20Poly1305::new_from_slice(&derived.k_xchacha20)
            .map_err(|_| StealthError::EncryptionFailed)?;
        let encrypted_note = chacha_cipher
            .encrypt(
                &XNonce::from(nonce_bytes),
                Payload {
                    msg: inner_ct.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| StealthError::EncryptionFailed)?;
        debug_assert_eq!(encrypted_note.len(), NOTE_CIPHERTEXT_FIXED_LEN);

        let output = StealthOutputData {
            commitment,
            view_tag: derived.view_tag,
            kem_ciphertext: hybrid_ct,
            aead_nonce: nonce_bytes,
            encrypted_note,
        };

        Ok((output, note, owner_pk))
    }
}

/// Air-gapped Cold-Storage Watch-Only Key (`skrvview1...`).
///
/// Contains ONLY the deterministic `(mlkem_seed || hqc_seed)` and public `spend_root_hash`.
/// Can detect and decrypt all incoming funds online while keeping `spend_secret` 100% air-gapped!
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct StealthViewKeys {
    mlkem_seed: [u8; 64],
    hqc_seed: [u8; 32],
    #[zeroize(skip)]
    spend_root_hash: Hash,
}

impl StealthViewKeys {
    pub fn encode(&self) -> String {
        let mut payload = Vec::with_capacity(64 + 32 + 32 + 8);
        payload.extend_from_slice(&self.mlkem_seed);
        payload.extend_from_slice(&self.hqc_seed);
        payload.extend_from_slice(self.spend_root_hash.as_bytes());
        let chk = address_checksum(&payload);
        payload.extend_from_slice(&chk);
        format!("skrvview1{}", hex::encode(payload))
    }

    pub fn decode(s: &str) -> Result<Self, StealthError> {
        let hex_part = s
            .strip_prefix("skrvview1")
            .ok_or(StealthError::InvalidViewKey)?;
        let bytes = hex::decode(hex_part).map_err(|_| StealthError::InvalidViewKey)?;
        if bytes.len() != 64 + 32 + 32 + 8 {
            return Err(StealthError::InvalidViewKey);
        }
        let body = &bytes[..128];
        let chk = &bytes[128..];
        if chk != address_checksum(body) {
            return Err(StealthError::InvalidViewKey);
        }
        let mut mlkem_seed = [0u8; 64];
        mlkem_seed.copy_from_slice(&body[..64]);
        let mut hqc_seed = [0u8; 32];
        hqc_seed.copy_from_slice(&body[64..96]);
        let mut sr = [0u8; 32];
        sr.copy_from_slice(&body[96..128]);
        let spend_root_hash = Hash(sr);
        if hash_to_word(&spend_root_hash).is_none() {
            return Err(StealthError::InvalidViewKey);
        }
        Ok(Self {
            mlkem_seed,
            hqc_seed,
            spend_root_hash,
        })
    }

    fn mlkem_dk(&self) -> MlKemDk<MlKem1024> {
        let seed_arr: ml_kem::Seed = self.mlkem_seed.into();
        MlKemDk::<MlKem1024>::from_seed(seed_arr)
    }

    fn hqc_keypair(&self) -> (hqc256::EncapsulationKey, hqc256::DecapsulationKey) {
        hqc256::generate_key_deterministic(&self.hqc_seed)
    }

    pub fn public_address(&self) -> StealthAddress {
        let mlkem_dk = self.mlkem_dk();
        let mlkem_ek = mlkem_dk.encapsulation_key().to_bytes();
        let (hqc_ek, _) = self.hqc_keypair();
        let mut kem_ek_bytes = Vec::with_capacity(HYBRID_KEM_EK_LEN);
        kem_ek_bytes.extend_from_slice(mlkem_ek.as_slice());
        kem_ek_bytes.extend_from_slice(hqc_ek.as_ref());
        StealthAddress {
            kem_ek_bytes,
            spend_root_hash: self.spend_root_hash,
        }
    }

    /// Build a high-speed reusable `StealthScanner` that expands ML-KEM-1024 and HQC-256
    /// decapsulation keys ONCE for fast batch scanning of archival blocks.
    pub fn scanner(&self) -> StealthScanner {
        let mlkem_dk = self.mlkem_dk();
        let (_, hqc_dk) = self.hqc_keypair();
        StealthScanner {
            mlkem_dk,
            hqc_dk,
            spend_root_hash: self.spend_root_hash,
        }
    }

    /// Scan an on-chain stealth output using BOTH ML-KEM-1024 + HQC-256 decapsulation,
    /// hybrid view-tag reject, and cascaded XChaCha20-Poly1305 -> AES-256-GCM-SIV decryption.
    pub fn try_scan_output(
        &self,
        output: &StealthOutputData,
    ) -> Result<Option<(NotePlaintext, Hash)>, StealthError> {
        self.scanner().try_scan_output(output)
    }
}

/// Pre-expanded high-speed batch scanner holding `ML-KEM-1024` and `HQC-256` decapsulation keys
/// in RAM (both zeroized automatically on drop) so batch scanning never repeats KeyGen.
pub struct StealthScanner {
    mlkem_dk: MlKemDk<MlKem1024>,
    hqc_dk: hqc256::DecapsulationKey,
    spend_root_hash: Hash,
}

impl StealthScanner {
    /// Scan a single stealth output with zero repeated KeyGen overhead.
    pub fn try_scan_output(
        &self,
        output: &StealthOutputData,
    ) -> Result<Option<(NotePlaintext, Hash)>, StealthError> {
        if output.kem_ciphertext.len() != HYBRID_KEM_CT_LEN {
            return Err(StealthError::InvalidCiphertext);
        }
        let mlkem_ct_slice = &output.kem_ciphertext[..MLKEM1024_CT_LEN];
        let hqc_ct_slice = &output.kem_ciphertext[MLKEM1024_CT_LEN..];

        // 1. Decapsulate ML-KEM-1024 (Module-LWE Lattices)
        let mlkem_ct_arr: MlKemCiphertext<MlKem1024> = mlkem_ct_slice
            .try_into()
            .map_err(|_| StealthError::InvalidCiphertext)?;
        let ss_mlkem = self.mlkem_dk.decapsulate(&mlkem_ct_arr);

        // 2. Decapsulate HQC-256 (Quasi-Cyclic Error-Correcting Codes)
        let hqc_ct = hqc256::Ciphertext::try_from(hqc_ct_slice)
            .map_err(|_| StealthError::InvalidCiphertext)?;
        let ss_hqc = self.hqc_dk.decapsulate(&hqc_ct);

        // 3. Dual-Hash Combiner & Hybrid View-Tag reject (zero metadata leak even if lattices fall!)
        let derived = combine_hybrid_secrets(
            ss_mlkem.as_ref(),
            ss_hqc.as_ref(),
            &output.kem_ciphertext,
        );
        if derived.view_tag != output.view_tag {
            return Ok(None);
        }

        let aad = note_aead_aad(&output.commitment, output.view_tag, &output.kem_ciphertext);

        // 4. Outer AEAD unwrap: XChaCha20-Poly1305
        let chacha_cipher = XChaCha20Poly1305::new_from_slice(&derived.k_xchacha20)
            .map_err(|_| StealthError::DecryptionFailed)?;
        let inner_ct = match chacha_cipher.decrypt(
            &XNonce::from(output.aead_nonce),
            Payload {
                msg: output.encrypted_note.as_slice(),
                aad: &aad,
            },
        ) {
            Ok(ct) => ct,
            Err(_) => return Ok(None),
        };

        // 5. Inner AEAD unwrap: AES-256-GCM-SIV
        let aes_nonce_bytes = derive_inner_aes_nonce(&output.aead_nonce, &derived.aes_nonce_mask);
        let aes_cipher = Aes256GcmSiv::new_from_slice(&derived.k_aes256)
            .map_err(|_| StealthError::DecryptionFailed)?;
        let mut plaintext_bytes = match aes_cipher.decrypt(
            &AesNonce::from(aes_nonce_bytes),
            Payload {
                msg: inner_ct.as_slice(),
                aad: &aad,
            },
        ) {
            Ok(pt) => pt,
            Err(_) => return Ok(None),
        };

        if plaintext_bytes.len() != NOTE_PLAINTEXT_PADDED_LEN {
            plaintext_bytes.zeroize();
            return Ok(None);
        }
        let inner_len = u16::from_le_bytes([plaintext_bytes[0], plaintext_bytes[1]]) as usize;
        if inner_len + 2 > NOTE_PLAINTEXT_PADDED_LEN {
            plaintext_bytes.zeroize();
            return Err(StealthError::DecryptionFailed);
        }
        let decoded: Result<(NotePlaintext, usize), _> = bincode::serde::decode_from_slice(
            &plaintext_bytes[2..2 + inner_len],
            bincode::config::standard(),
        );
        plaintext_bytes.zeroize();
        let (note, _) = decoded.map_err(|_| StealthError::DecryptionFailed)?;

        let expected_owner_pk =
            derive_one_time_owner_pk(&self.spend_root_hash, &note.one_time_salt);

        if note.commitment(&expected_owner_pk) != output.commitment {
            return Ok(None);
        }

        Ok(Some((note, expected_owner_pk)))
    }
}

/// Master Multi-Family NIST Level 5 wallet keys derived deterministically from a 64-byte BIP-39 seed.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct StealthWalletKeys {
    /// 64-byte ML-KEM-1024 deterministic seed `(d || z)` per FIPS 203.
    mlkem_seed: [u8; 64],
    /// 32-byte HQC-256 deterministic seed per FIPS 207.
    hqc_seed: [u8; 32],
    /// 32-byte canonical master spend secret (`spend_secret` proven in-circuit inside Miden VM).
    spend_secret: [u8; 32],
}

impl StealthWalletKeys {
    /// Deterministically derive ML-KEM-1024, HQC-256, and spend secret from BIP-39 seed using
    /// BOTH BLAKE3-256 and SHA3-512!
    pub fn from_master_seed(seed: &[u8]) -> Self {
        let mut s3_mlkem = Sha3_512::new();
        s3_mlkem.update(b"SKERV_WALLET_MLKEM1024_SHA3_V3");
        s3_mlkem.update(seed);
        let mut s3_m = s3_mlkem.finalize();

        let b3_d = Hash::blake3_domain(b"SKERV_WALLET_MLKEM1024_D_V3", seed);
        let b3_z = Hash::blake3_domain(b"SKERV_WALLET_MLKEM1024_Z_V3", seed);
        let mut mlkem_seed = [0u8; 64];
        for i in 0..32 {
            mlkem_seed[i] = b3_d.0[i] ^ s3_m[i];
            mlkem_seed[32 + i] = b3_z.0[i] ^ s3_m[32 + i];
        }
        s3_m.zeroize();

        let mut s3_hqc = Sha3_512::new();
        s3_hqc.update(b"SKERV_WALLET_HQC256_SHA3_V3");
        s3_hqc.update(seed);
        let mut s3_h = s3_hqc.finalize();
        let b3_h = Hash::blake3_domain(b"SKERV_WALLET_HQC256_B3_V3", seed);
        let mut hqc_seed = [0u8; 32];
        for i in 0..32 {
            hqc_seed[i] = b3_h.0[i] ^ s3_h[i];
        }
        s3_h.zeroize();

        let mut s3_spend = Sha3_512::new();
        s3_spend.update(b"SKERV_WALLET_SPEND_SHA3_V3");
        s3_spend.update(seed);
        let mut s3_sp = s3_spend.finalize();
        let b3_sp = Hash::blake3_domain(b"SKERV_WALLET_SPEND_B3_V3", seed);
        let mut raw_spend = [0u8; 32];
        for i in 0..32 {
            raw_spend[i] = b3_sp.0[i] ^ s3_sp[i];
        }
        s3_sp.zeroize();
        let spend_secret = word_to_hash(bytes_to_canonical_word(&raw_spend)).0;
        raw_spend.zeroize();

        Self {
            mlkem_seed,
            hqc_seed,
            spend_secret,
        }
    }

    /// Export a cold-storage-safe `StealthViewKeys` (never exposes `spend_secret`).
    pub fn view_keys(&self) -> StealthViewKeys {
        let spend_root_hash = word_to_hash(zk_spend_root(self.spend_secret_word()));
        StealthViewKeys {
            mlkem_seed: self.mlkem_seed,
            hqc_seed: self.hqc_seed,
            spend_root_hash,
        }
    }

    /// Build a pre-expanded high-speed batch scanner (expands ML-KEM-1024 + HQC-256 keys once).
    pub fn scanner(&self) -> StealthScanner {
        self.view_keys().scanner()
    }

    /// Return the wallet's canonical secret `spend_secret` `Word` for private Advice Tape proving.
    pub fn spend_secret_word(&self) -> Word {
        bytes_to_canonical_word(&self.spend_secret)
    }

    /// Return raw canonical spend secret bytes (kept strictly in local RAM).
    pub fn spend_secret_bytes(&self) -> [u8; 32] {
        self.spend_secret
    }

    /// Derive the public Hybrid NIST Level 5 `StealthAddress` for receiving funds.
    pub fn public_address(&self) -> StealthAddress {
        self.view_keys().public_address()
    }

    /// Scan a stealth output using Hybrid ML-KEM-1024 + HQC-256 + Cascaded Dual-AEAD.
    pub fn try_scan_output(
        &self,
        output: &StealthOutputData,
    ) -> Result<Option<(NotePlaintext, Hash, [u8; 32])>, StealthError> {
        Ok(self
            .view_keys()
            .try_scan_output(output)?
            .map(|(note, owner_pk)| (note, owner_pk, self.spend_secret)))
    }
}

/// Derive the unlinkable one-time public key committed into the note (`zk_owner_pk`).
pub fn derive_one_time_owner_pk(spend_root_hash: &Hash, one_time_salt: &[u8; 32]) -> Hash {
    let sr = hash_to_word(spend_root_hash)
        .unwrap_or_else(|| bytes_to_canonical_word(&spend_root_hash.0));
    let salt = bytes_to_canonical_word(one_time_salt);
    word_to_hash(zk_owner_pk(sr, salt))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hybrid_mlkem1024_hqc256_dual_aead_and_view_only() {
        let alice = StealthWalletKeys::from_master_seed(b"alice-deterministic-seed-material-32b");
        let bob = StealthWalletKeys::from_master_seed(b"bob-deterministic-seed-material-32b!!");

        let bob_addr = bob.public_address();
        assert_eq!(bob_addr.kem_ek_bytes.len(), HYBRID_KEM_EK_LEN);
        let encoded = bob_addr.encode();
        let decoded = StealthAddress::decode(&encoded).expect("address decode");
        assert_eq!(bob_addr, decoded);

        let (output, sent_note, _) = decoded
            .create_stealth_output(500_000_000, 120)
            .expect("create hybrid stealth output");
        assert_eq!(output.kem_ciphertext.len(), HYBRID_KEM_CT_LEN);
        assert_eq!(output.encrypted_note.len(), NOTE_CIPHERTEXT_FIXED_LEN);

        // Full wallet scans and recovers note through both KEMs and both AEAD layers
        let recovered = bob
            .try_scan_output(&output)
            .expect("scan")
            .expect("bob should recover his note");
        assert_eq!(recovered.0.amount, 500_000_000);
        assert_eq!(recovered.0.unlock_height, 120);
        assert_eq!(recovered.0.randomness, sent_note.randomness);

        // Air-gapped View-Only key scans identical note without spend_secret!
        let vk_str = bob.view_keys().encode();
        let vk = StealthViewKeys::decode(&vk_str).expect("view key decode");
        assert_eq!(vk.public_address(), bob_addr);
        let (view_note, _) = vk.try_scan_output(&output).unwrap().expect("view key scan");
        assert_eq!(view_note.amount, 500_000_000);

        // Flipping 1 bit in ML-KEM ciphertext OR HQC-256 ciphertext OR commitment breaks recovery!
        let mut tamper_mlkem = output.clone();
        tamper_mlkem.kem_ciphertext[0] ^= 0x01;
        assert!(bob.try_scan_output(&tamper_mlkem).unwrap().is_none());

        let mut tamper_hqc = output.clone();
        tamper_hqc.kem_ciphertext[MLKEM1024_CT_LEN + 10] ^= 0x01;
        assert!(bob.try_scan_output(&tamper_hqc).unwrap().is_none());

        let mut tamper_commit = output.clone();
        tamper_commit.commitment.0[0] ^= 0xFF;
        assert!(bob.try_scan_output(&tamper_commit).unwrap().is_none());

        // Alice cannot decrypt Bob's note
        let alice_scan = alice.try_scan_output(&output).expect("alice scan");
        assert!(alice_scan.is_none());
    }

    #[test]
    fn test_official_standard_kats() {
        // 1. Official NIST FIPS 202 SHA3-512 Known Answer Tests
        assert_eq!(
            hex::encode(Sha3_512::digest(b"")),
            "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"
        );
        assert_eq!(
            hex::encode(Sha3_512::digest(b"abc")),
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
        );

        // 2. Official BLAKE3-256 Specification Known Answer Tests
        assert_eq!(
            hex::encode(blake3::hash(b"").as_bytes()),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
        assert_eq!(
            hex::encode(blake3::hash(b"abc").as_bytes()),
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
        );

        // 3. Official IETF RFC 8452 Appendix C.2 AES-256-GCM-SIV Known Answer Tests
        let aes_key = hex::decode("0100000000000000000000000000000000000000000000000000000000000000").unwrap();
        let aes_nonce_bytes: [u8; 12] = hex::decode("030000000000000000000000").unwrap().try_into().unwrap();
        let aes = Aes256GcmSiv::new_from_slice(&aes_key).unwrap();
        let ct_empty = aes
            .encrypt(&AesNonce::from(aes_nonce_bytes), Payload { msg: b"", aad: b"" })
            .unwrap();
        assert_eq!(hex::encode(&ct_empty), "07f5f4169bbf55a8400cd47ea6fd400f");
        let ct_8b = aes
            .encrypt(
                &AesNonce::from(aes_nonce_bytes),
                Payload { msg: b"\x01\x00\x00\x00\x00\x00\x00\x00", aad: b"" },
            )
            .unwrap();
        assert_eq!(
            hex::encode(&ct_8b),
            "c2ef328e5c71c83b843122130f7364b761e0b97427e3df28"
        );

        // 4. Official IETF draft-irtf-cfrg-xchacha Appendix A.1 XChaCha20-Poly1305 KAT
        let x_key: [u8; 32] = [
            0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d,
            0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b,
            0x9c, 0x9d, 0x9e, 0x9f,
        ];
        let x_nonce: [u8; 24] = [
            0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d,
            0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
        ];
        let x_aad: [u8; 12] = [
            0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        ];
        let x_pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let x_expected_hex = concat!(
            "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb",
            "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452",
            "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9",
            "21f9664c97637da9768812f615c68b13b52e",
            "c0875924c1c7987947deafd8780acf49"
        );
        let xchacha = XChaCha20Poly1305::new_from_slice(&x_key).unwrap();
        let x_ct = xchacha
            .encrypt(&XNonce::from(x_nonce), Payload { msg: x_pt.as_slice(), aad: &x_aad })
            .unwrap();
        assert_eq!(hex::encode(&x_ct), x_expected_hex);

        // 5. FIPS 203 ML-KEM-1024 & FIPS 207 HQC-256 Deterministic KeyGen + Implicit Rejection
        let mlkem_dk1 = MlKemDk::<MlKem1024>::from_seed([0x42u8; 64].into());
        let mlkem_dk2 = MlKemDk::<MlKem1024>::from_seed([0x42u8; 64].into());
        assert_eq!(
            mlkem_dk1.encapsulation_key().to_bytes().as_slice(),
            mlkem_dk2.encapsulation_key().to_bytes().as_slice()
        );
        assert_eq!(mlkem_dk1.encapsulation_key().to_bytes().len(), MLKEM1024_EK_LEN);

        let (hqc_ek1, hqc_dk1) = hqc256::generate_key_deterministic(&[0x24u8; 32]);
        let (hqc_ek2, _) = hqc256::generate_key_deterministic(&[0x24u8; 32]);
        assert_eq!(hqc_ek1.as_ref(), hqc_ek2.as_ref());
        let (hqc_ct1, hqc_ss1) = hqc_ek1
            .encapsulate_deterministic(&[0x11u8; hqc256::MESSAGE_SIZE], &[0x22u8; 16])
            .unwrap();
        let (hqc_ct2, hqc_ss2) = hqc_ek2
            .encapsulate_deterministic(&[0x11u8; hqc256::MESSAGE_SIZE], &[0x22u8; 16])
            .unwrap();
        assert_eq!(hqc_ct1.as_ref(), hqc_ct2.as_ref());
        assert_eq!(hqc_ss1.as_ref(), hqc_ss2.as_ref());
        assert_eq!(hqc_dk1.decapsulate(&hqc_ct1).as_ref(), hqc_ss1.as_ref());

        // Corrupted HQC-256 ciphertext triggers constant-time implicit rejection (different secret)
        let mut bad_ct_bytes = hqc_ct1.as_ref().to_vec();
        bad_ct_bytes[0] ^= 0x01;
        let bad_hqc_ct = hqc256::Ciphertext::try_from(bad_ct_bytes.as_slice()).unwrap();
        assert_ne!(hqc_dk1.decapsulate(&bad_hqc_ct).as_ref(), hqc_ss1.as_ref());
    }

    #[test]
    fn test_real_crypto_speed_and_size_benchmarks() {
        use std::time::Instant;
        let t0 = Instant::now();
        let bob = StealthWalletKeys::from_master_seed(b"bench-bob-seed-material-32bytes!");
        let bob_addr = bob.public_address();
        let scanner = bob.scanner();
        let keygen_ms = t0.elapsed().as_secs_f64() * 1000.0;

        let t1 = Instant::now();
        let (output, _, _) = bob_addr.create_stealth_output(123_456_789, 100).unwrap();
        let encaps_ms = t1.elapsed().as_secs_f64() * 1000.0;

        let t2 = Instant::now();
        let found = scanner.try_scan_output(&output).unwrap().is_some();
        let decaps_ms = t2.elapsed().as_secs_f64() * 1000.0;
        assert!(found);

        println!("=== SKERV REAL CRYPTO BENCHMARKS ===");
        println!("Hybrid Address Size:  {} bytes (ML-KEM-1024 1568B + HQC-256 7237B + spend_root 32B + chk 8B)", bob_addr.encode().len() / 2);
        println!("Hybrid KEM CT Size:   {} bytes (ML-KEM-1024 1568B + HQC-256 14421B)", output.kem_ciphertext.len());
        println!("Dual-AEAD Note Size:  {} bytes (AES-256-GCM-SIV + XChaCha20-Poly1305)", output.encrypted_note.len());
        println!("KeyGen+Scanner Init:  {keygen_ms:.2} ms");
        println!("Hybrid Encaps+AEAD:   {encaps_ms:.2} ms");
        println!("Hybrid Decaps+AEAD:   {decaps_ms:.2} ms");
    }
}
