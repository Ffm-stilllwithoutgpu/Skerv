//! Post-quantum stealth addressing and note encryption:
//!
//! 1. FIPS 203 `ML-KEM-1024` encapsulation (`1,568 B` public key / `1,568 B` ciphertext).
//! 2. Key derivation combining `BLAKE3-256` and `SHA3-512` over `(shared_secret || ciphertext)`.
//! 3. Fixed 160-byte note encryption: `AES-256-GCM-SIV` inside `XChaCha20-Poly1305` with AAD
//!    binding `(commitment || view_tag || kem_ciphertext)`.
//! 4. Watch-only scanning keys (`StealthViewKeys`) exporting `(mlkem_seed || spend_root_hash)`
//!    without `spend_secret`.

use crate::zk_primitives::{
    bytes40_to_canonical_digest, bytes40_to_canonical_zk, digest_to_zk, zk_note_commitment,
    zk_owner_pk, zk_spend_root, zk_to_digest,
};
use aes_gcm_siv::{
    aead::{Aead, KeyInit, Payload},
    Aes256GcmSiv, Nonce as AesNonce,
};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ml_kem::{
    kem::{Decapsulate, Encapsulate, KeyExport},
    Ciphertext as MlKemCiphertext, DecapsulationKey as MlKemDk, EncapsulationKey as MlKemEk,
    MlKem1024,
};
use serde::{Deserialize, Serialize};
use sha3::{Digest as Sha3Digest, Sha3_512};
use skerv_core::{Hash, StealthOutputData, ZkDigest, EXACT_MAX_SUPPLY};
use thiserror::Error;
use triton_vm::prelude::{BFieldElement, Digest};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// NIST Level 5 ML-KEM-1024 encapsulation key byte length (FIPS 203).
pub const MLKEM1024_EK_LEN: usize = 1568;
/// NIST Level 5 ML-KEM-1024 ciphertext byte length (FIPS 203).
pub const MLKEM1024_CT_LEN: usize = 1568;
/// Constant padded plaintext length for `NotePlaintext` (prevents output-size fingerprinting).
pub const NOTE_PLAINTEXT_PADDED_LEN: usize = 128;
/// Exact on-chain two-layer AEAD ciphertext length:
/// `128 B plaintext + 16 B AES-256-GCM-SIV tag + 16 B XChaCha20-Poly1305 tag = 160 bytes`.
pub const NOTE_CIPHERTEXT_FIXED_LEN: usize = NOTE_PLAINTEXT_PADDED_LEN + 16 + 16;

#[derive(Debug, Error)]
pub enum StealthError {
    #[error("invalid ML-KEM-1024 encapsulation key")]
    InvalidEncapsulationKey,
    #[error("invalid ML-KEM-1024 ciphertext")]
    InvalidCiphertext,
    #[error("invalid stealth address encoding")]
    InvalidAddress,
    #[error("invalid view-only key encoding")]
    InvalidViewKey,
    #[error("note AEAD encryption failed")]
    EncryptionFailed,
    #[error("note AEAD decryption failed")]
    DecryptionFailed,
    #[error("note amount or unlock height out of canonical bounds")]
    InvalidNoteBounds,
    #[error("randomness generation failed")]
    RngFailed,
}

/// Decrypted note payload carried inside a stealth output.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct NotePlaintext {
    /// Note value in atomic units (1 SKRV = 10^8).
    pub amount: u64,
    /// Canonical 5-element Goldilocks Tip5 blinding factor.
    pub randomness: ZkDigest,
    /// Minimum block height at which this note becomes spendable (maturity rule).
    pub unlock_height: u64,
    /// Canonical 5-element Goldilocks one-time stealth salt.
    pub one_time_salt: ZkDigest,
}

impl NotePlaintext {
    /// Compute the exact 40-byte Tip5 commitment stored in the Depth-31 commitment tree
    /// and verified in-circuit inside Triton VM.
    pub fn commitment(&self, owner_pk: &ZkDigest) -> ZkDigest {
        let owner_d = zk_to_digest(owner_pk)
            .unwrap_or_else(|| bytes40_to_canonical_digest(&owner_pk.to_bytes()));
        let rand_d = zk_to_digest(&self.randomness)
            .unwrap_or_else(|| bytes40_to_canonical_digest(&self.randomness.to_bytes()));
        digest_to_zk(zk_note_commitment(
            self.amount,
            self.unlock_height,
            owner_d,
            rand_d,
        ))
    }
}

/// Derived symmetric keys and stealth metadata from `(ss_mlkem || ct_mlkem)`.
#[derive(Zeroize, ZeroizeOnDrop)]
struct DerivedOutputKeys {
    k_aes256: [u8; 32],
    k_xchacha20: [u8; 32],
    aes_nonce_mask: [u8; 12],
    view_tag: u8,
    one_time_salt: ZkDigest,
}

fn combine_kem_secrets(ss_mlkem: &[u8], ct_mlkem: &[u8]) -> DerivedOutputKeys {
    // 1. SHA3-512 (NIST FIPS 202)
    let mut sha3_h = Sha3_512::new();
    sha3_h.update(b"SKERV_MLKEM1024_SHA3_512_V4");
    sha3_h.update(ss_mlkem);
    sha3_h.update(ct_mlkem);
    let mut sha3_digest = sha3_h.finalize();

    // 2. BLAKE3-256
    let mut b3_h = blake3::Hasher::new();
    b3_h.update(b"SKERV_MLKEM1024_BLAKE3_V4");
    b3_h.update(ss_mlkem);
    b3_h.update(ct_mlkem);
    let mut b3_digest = *b3_h.finalize().as_bytes();

    // Combine both digests before deriving per-layer keys.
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

    // View tag bound to ML-KEM-1024 + SHA3-512 + BLAKE3
    let vt_b3 = Hash::blake3_domain(b"SKERV_VIEW_TAG_V3", &master).as_bytes()[0];
    let view_tag = vt_b3 ^ aes_out[44];

    // Unlinkable canonical 40-byte one-time stealth salt (BLAKE3 XOF XOR SHA3-512)
    let mut salt_b3_h = blake3::Hasher::new();
    salt_b3_h.update(b"SKERV_ONE_TIME_SALT_V4");
    salt_b3_h.update(&master);
    let mut salt_raw = [0u8; 40];
    salt_b3_h.finalize_xof().fill(&mut salt_raw);

    let mut salt_s3_h = Sha3_512::new();
    salt_s3_h.update(b"SKERV_ONE_TIME_SALT_SHA3_V4");
    salt_s3_h.update(&master);
    let mut salt_s3 = salt_s3_h.finalize();
    for i in 0..40 {
        salt_raw[i] ^= salt_s3[i];
    }
    let one_time_salt = bytes40_to_canonical_zk(&salt_raw);

    sha3_digest.zeroize();
    b3_digest.zeroize();
    master.zeroize();
    aes_out.zeroize();
    salt_raw.zeroize();
    salt_s3.zeroize();

    DerivedOutputKeys {
        k_aes256,
        k_xchacha20,
        aes_nonce_mask,
        view_tag,
        one_time_salt,
    }
}

/// Build AEAD associated data binding `(commitment || view_tag || kem_ciphertext)`.
fn note_aead_aad(commitment: &ZkDigest, view_tag: u8, kem_ciphertext: &[u8]) -> [u8; 64] {
    let commit_bytes = commitment.to_bytes();
    let mut b3 = blake3::Hasher::new();
    b3.update(b"SKERV_NOTE_AAD_B3_V4");
    b3.update(&commit_bytes);
    b3.update(&[view_tag]);
    b3.update(kem_ciphertext);

    let mut s3 = Sha3_512::new();
    s3.update(b"SKERV_NOTE_AAD_SHA3_V4");
    s3.update(&commit_bytes);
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

/// Public ML-KEM-1024 stealth receiving address (`skrv1...`, Base58-encoded).
/// Contains `ML-KEM-1024 EK (1,568 B)` and canonical Tip5 `spend_root (40 B)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StealthAddress {
    /// Raw FIPS 203 ML-KEM-1024 encapsulation key bytes (1,568 B).
    pub kem_ek_bytes: Vec<u8>,
    /// Public `spend_root = Tip5::hash_pair(DOM_SPEND_ROOT, spend_secret)` verified in-circuit.
    pub spend_root_hash: ZkDigest,
}

impl StealthAddress {
    /// Encode as a Base58 mainnet `skrv1...` string with an 8-byte checksum (`BLAKE3 || SHA3`).
    pub fn encode(&self) -> String {
        self.encode_for_network(false)
    }

    /// Encode as Base58 with network-specific prefix (`skrv1...` mainnet, `skrvt1...` testnet).
    pub fn encode_for_network(&self, is_testnet: bool) -> String {
        let prefix = if is_testnet { "skrvt1" } else { "skrv1" };
        let mut payload = Vec::with_capacity(MLKEM1024_EK_LEN + ZkDigest::BYTES + 8);
        payload.extend_from_slice(&self.kem_ek_bytes);
        payload.extend_from_slice(&self.spend_root_hash.to_bytes());
        let chk = address_checksum(&payload);
        payload.extend_from_slice(&chk);
        format!("{prefix}{}", bs58::encode(&payload).into_string())
    }

    /// Decode a Base58 mainnet `skrv1...` address and verify checksum, canonical spend root,
    /// and FIPS 203 ML-KEM-1024 encapsulation key modulus bounds.
    pub fn decode(s: &str) -> Result<Self, StealthError> {
        Self::decode_for_network(s, false)
    }

    /// Decode a Base58 network-scoped address (`skrv1...` mainnet, `skrvt1...` testnet).
    pub fn decode_for_network(s: &str, is_testnet: bool) -> Result<Self, StealthError> {
        let prefix = if is_testnet { "skrvt1" } else { "skrv1" };
        let b58_part = s
            .trim()
            .strip_prefix(prefix)
            .ok_or(StealthError::InvalidAddress)?;
        if b58_part.is_empty() || b58_part.len() > 2_300 {
            return Err(StealthError::InvalidAddress);
        }
        let bytes = bs58::decode(b58_part)
            .into_vec()
            .map_err(|_| StealthError::InvalidAddress)?;
        if bytes.len() != MLKEM1024_EK_LEN + ZkDigest::BYTES + 8 {
            return Err(StealthError::InvalidAddress);
        }
        let body = &bytes[..MLKEM1024_EK_LEN + ZkDigest::BYTES];
        let chk = &bytes[MLKEM1024_EK_LEN + ZkDigest::BYTES..];
        if chk != address_checksum(body) {
            return Err(StealthError::InvalidAddress);
        }
        let kem_ek_bytes = body[..MLKEM1024_EK_LEN].to_vec();
        let ek_arr: ml_kem::Key<MlKemEk<MlKem1024>> = kem_ek_bytes
            .as_slice()
            .try_into()
            .map_err(|_| StealthError::InvalidEncapsulationKey)?;
        MlKemEk::<MlKem1024>::new(&ek_arr).map_err(|_| StealthError::InvalidEncapsulationKey)?;

        let mut sr_bytes = [0u8; ZkDigest::BYTES];
        sr_bytes.copy_from_slice(&body[MLKEM1024_EK_LEN..]);
        let spend_root_hash = ZkDigest::from_bytes(&sr_bytes);
        if zk_to_digest(&spend_root_hash).is_none() {
            return Err(StealthError::InvalidAddress);
        }
        Ok(Self {
            kem_ek_bytes,
            spend_root_hash,
        })
    }

    /// Return a 16-character visual verification fingerprint (`XXXX-XXXX-XXXX-XXXX`)
    /// derived from `BLAKE3 XOR SHA3-512` over `(kem_ek_bytes || spend_root_hash)`.
    /// Display-only: cannot be used in place of the full `skrv1...` address.
    pub fn fingerprint(&self) -> String {
        let sr = self.spend_root_hash.to_bytes();
        let mut b3 = blake3::Hasher::new();
        b3.update(b"SKERV_ADDRESS_FINGERPRINT_V1");
        b3.update(&self.kem_ek_bytes);
        b3.update(&sr);
        let b3_out = b3.finalize();

        let mut s3 = Sha3_512::new();
        s3.update(b"SKERV_ADDRESS_FINGERPRINT_V1");
        s3.update(&self.kem_ek_bytes);
        s3.update(&sr);
        let s3_out = s3.finalize();

        let mut fp = [0u8; 8];
        for i in 0..8 {
            fp[i] = b3_out.as_bytes()[i] ^ s3_out[i];
        }
        format!(
            "{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}",
            fp[0], fp[1], fp[2], fp[3], fp[4], fp[5], fp[6], fp[7]
        )
    }

    /// Encapsulate a constant-size ML-KEM-1024 stealth output to this address:
    /// 1. Run FIPS 203 `ML-KEM-1024.Encaps`.
    /// 2. Combine shared secret + ciphertext via `BLAKE3 + SHA3-512`.
    /// 3. Derive unlinkable `owner_pk` and encrypt padded `NotePlaintext` with
    ///    `XChaCha20-Poly1305(AES-256-GCM-SIV(padded, aad), aad)` (`160` bytes exact).
    pub fn create_stealth_output(
        &self,
        amount: u64,
        unlock_height: u64,
    ) -> Result<(StealthOutputData, NotePlaintext, ZkDigest), StealthError> {
        if amount > EXACT_MAX_SUPPLY || unlock_height >= BFieldElement::P {
            return Err(StealthError::InvalidNoteBounds);
        }
        if self.kem_ek_bytes.len() != MLKEM1024_EK_LEN {
            return Err(StealthError::InvalidEncapsulationKey);
        }

        let ek_arr: ml_kem::Key<MlKemEk<MlKem1024>> = self
            .kem_ek_bytes
            .as_slice()
            .try_into()
            .map_err(|_| StealthError::InvalidEncapsulationKey)?;
        let mlkem_ek =
            MlKemEk::<MlKem1024>::new(&ek_arr).map_err(|_| StealthError::InvalidEncapsulationKey)?;
        let (mlkem_ct, mut ss_mlkem) = mlkem_ek.encapsulate();

        let kem_ct = mlkem_ct.as_slice().to_vec();
        debug_assert_eq!(kem_ct.len(), MLKEM1024_CT_LEN);

        let derived = combine_kem_secrets(ss_mlkem.as_ref(), &kem_ct);
        ss_mlkem.zeroize();
        let owner_pk = derive_one_time_owner_pk(&self.spend_root_hash, &derived.one_time_salt);

        let mut raw_rand = [0u8; 40];
        getrandom::fill(&mut raw_rand).map_err(|_| StealthError::RngFailed)?;
        let randomness = bytes40_to_canonical_zk(&raw_rand);
        raw_rand.zeroize();

        let mut nonce_bytes = [0u8; 24];
        getrandom::fill(&mut nonce_bytes).map_err(|_| StealthError::RngFailed)?;

        let note = NotePlaintext {
            amount,
            randomness,
            unlock_height,
            one_time_salt: derived.one_time_salt,
        };
        let commitment = note.commitment(&owner_pk);
        let aad = note_aead_aad(&commitment, derived.view_tag, &kem_ct);

        let mut serialized_note = bincode::serde::encode_to_vec(&note, bincode::config::standard())
            .map_err(|_| StealthError::EncryptionFailed)?;
        if serialized_note.len() + 2 > NOTE_PLAINTEXT_PADDED_LEN {
            serialized_note.zeroize();
            return Err(StealthError::EncryptionFailed);
        }
        let mut padded = [0u8; NOTE_PLAINTEXT_PADDED_LEN];
        padded[..2].copy_from_slice(&(serialized_note.len() as u16).to_le_bytes());
        padded[2..2 + serialized_note.len()].copy_from_slice(&serialized_note);
        serialized_note.zeroize();

        // Layer 1 (Inner): AES-256-GCM-SIV (RFC 8452)
        let mut aes_nonce_bytes = derive_inner_aes_nonce(&nonce_bytes, &derived.aes_nonce_mask);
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
        aes_nonce_bytes.zeroize();

        // Layer 2 (Outer): XChaCha20-Poly1305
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
            kem_ciphertext: kem_ct,
            aead_nonce: nonce_bytes,
            encrypted_note,
        };

        Ok((output, note, owner_pk))
    }
}

/// Watch-only scanning key (`skrvview1...`, Base58-encoded).
///
/// Contains `mlkem_seed` and public `spend_root_hash` without `spend_secret`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct StealthViewKeys {
    mlkem_seed: [u8; 64],
    #[zeroize(skip)]
    spend_root_hash: ZkDigest,
}

impl StealthViewKeys {
    pub fn encode(&self) -> String {
        self.encode_for_network(false)
    }

    pub fn encode_for_network(&self, is_testnet: bool) -> String {
        let prefix = if is_testnet { "skrvtview1" } else { "skrvview1" };
        let mut payload = Vec::with_capacity(64 + ZkDigest::BYTES + 8);
        payload.extend_from_slice(&self.mlkem_seed);
        payload.extend_from_slice(&self.spend_root_hash.to_bytes());
        let chk = address_checksum(&payload);
        payload.extend_from_slice(&chk);
        let encoded = format!("{prefix}{}", bs58::encode(&payload).into_string());
        payload.zeroize();
        encoded
    }

    pub fn decode(s: &str) -> Result<Self, StealthError> {
        Self::decode_for_network(s, false)
    }

    pub fn decode_for_network(s: &str, is_testnet: bool) -> Result<Self, StealthError> {
        let prefix = if is_testnet { "skrvtview1" } else { "skrvview1" };
        let b58_part = s
            .trim()
            .strip_prefix(prefix)
            .ok_or(StealthError::InvalidViewKey)?;
        if b58_part.is_empty() || b58_part.len() > 200 {
            return Err(StealthError::InvalidViewKey);
        }
        let mut bytes = bs58::decode(b58_part)
            .into_vec()
            .map_err(|_| StealthError::InvalidViewKey)?;
        if bytes.len() != 64 + ZkDigest::BYTES + 8 {
            bytes.zeroize();
            return Err(StealthError::InvalidViewKey);
        }
        let body = &bytes[..64 + ZkDigest::BYTES];
        let chk = &bytes[64 + ZkDigest::BYTES..];
        if chk != address_checksum(body) {
            bytes.zeroize();
            return Err(StealthError::InvalidViewKey);
        }
        let mut mlkem_seed = [0u8; 64];
        mlkem_seed.copy_from_slice(&body[..64]);
        let mut sr = [0u8; ZkDigest::BYTES];
        sr.copy_from_slice(&body[64..64 + ZkDigest::BYTES]);
        bytes.zeroize();
        let spend_root_hash = ZkDigest::from_bytes(&sr);
        if zk_to_digest(&spend_root_hash).is_none() {
            mlkem_seed.zeroize();
            return Err(StealthError::InvalidViewKey);
        }
        Ok(Self {
            mlkem_seed,
            spend_root_hash,
        })
    }

    fn mlkem_dk(&self) -> MlKemDk<MlKem1024> {
        let mut seed_arr: ml_kem::Seed = self.mlkem_seed.into();
        let dk = MlKemDk::<MlKem1024>::from_seed(seed_arr);
        seed_arr.zeroize();
        dk
    }

    pub fn public_address(&self) -> StealthAddress {
        let mlkem_dk = self.mlkem_dk();
        let mlkem_ek = mlkem_dk.encapsulation_key().to_bytes();
        StealthAddress {
            kem_ek_bytes: mlkem_ek.as_slice().to_vec(),
            spend_root_hash: self.spend_root_hash,
        }
    }

    /// Build a reusable `StealthScanner` that expands the ML-KEM-1024 decapsulation key once.
    pub fn scanner(&self) -> StealthScanner {
        let mlkem_dk = self.mlkem_dk();
        StealthScanner {
            mlkem_dk,
            spend_root_hash: self.spend_root_hash,
        }
    }

    /// Scan an on-chain stealth output using ML-KEM-1024 decapsulation,
    /// view-tag reject, and XChaCha20-Poly1305 -> AES-256-GCM-SIV decryption.
    pub fn try_scan_output(
        &self,
        output: &StealthOutputData,
    ) -> Result<Option<(NotePlaintext, ZkDigest)>, StealthError> {
        self.scanner().try_scan_output(output)
    }
}

/// Pre-expanded batch scanner holding the `ML-KEM-1024` decapsulation key in RAM
/// (zeroized automatically on drop).
pub struct StealthScanner {
    mlkem_dk: MlKemDk<MlKem1024>,
    spend_root_hash: ZkDigest,
}

impl StealthScanner {
    /// Scan a single stealth output without repeating key expansion.
    pub fn try_scan_output(
        &self,
        output: &StealthOutputData,
    ) -> Result<Option<(NotePlaintext, ZkDigest)>, StealthError> {
        if output.kem_ciphertext.len() != MLKEM1024_CT_LEN
            || output.encrypted_note.len() != NOTE_CIPHERTEXT_FIXED_LEN
        {
            return Ok(None);
        }

        let mlkem_ct_arr: MlKemCiphertext<MlKem1024> =
            match output.kem_ciphertext.as_slice().try_into() {
                Ok(arr) => arr,
                Err(_) => return Ok(None),
            };
        let mut ss_mlkem = self.mlkem_dk.decapsulate(&mlkem_ct_arr);

        let derived = combine_kem_secrets(ss_mlkem.as_ref(), &output.kem_ciphertext);
        ss_mlkem.zeroize();
        if derived.view_tag != output.view_tag {
            return Ok(None);
        }

        let aad = note_aead_aad(&output.commitment, output.view_tag, &output.kem_ciphertext);

        // Outer AEAD unwrap: XChaCha20-Poly1305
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

        // Inner AEAD unwrap: AES-256-GCM-SIV
        let mut aes_nonce_bytes =
            derive_inner_aes_nonce(&output.aead_nonce, &derived.aes_nonce_mask);
        let aes_cipher = Aes256GcmSiv::new_from_slice(&derived.k_aes256)
            .map_err(|_| StealthError::DecryptionFailed)?;
        let mut plaintext_bytes = match aes_cipher.decrypt(
            &AesNonce::from(aes_nonce_bytes),
            Payload {
                msg: inner_ct.as_slice(),
                aad: &aad,
            },
        ) {
            Ok(pt) => {
                aes_nonce_bytes.zeroize();
                pt
            }
            Err(_) => {
                aes_nonce_bytes.zeroize();
                return Ok(None);
            }
        };

        if plaintext_bytes.len() != NOTE_PLAINTEXT_PADDED_LEN {
            plaintext_bytes.zeroize();
            return Ok(None);
        }
        let inner_len = u16::from_le_bytes([plaintext_bytes[0], plaintext_bytes[1]]) as usize;
        if inner_len + 2 > NOTE_PLAINTEXT_PADDED_LEN {
            plaintext_bytes.zeroize();
            return Ok(None);
        }
        let decoded: Result<(NotePlaintext, usize), _> = bincode::serde::decode_from_slice(
            &plaintext_bytes[2..2 + inner_len],
            bincode::config::standard(),
        );
        plaintext_bytes.zeroize();
        let (note, _) = match decoded {
            Ok(v) => v,
            Err(_) => return Ok(None),
        };

        // Verify canonical bounds (prevents Goldilocks mod-P amount/unlock_height spoofing),
        // one_time_salt binding, and canonical randomness.
        if note.amount > EXACT_MAX_SUPPLY
            || note.unlock_height >= BFieldElement::P
            || note.one_time_salt != derived.one_time_salt
            || zk_to_digest(&note.randomness).is_none()
        {
            return Ok(None);
        }

        let expected_owner_pk =
            derive_one_time_owner_pk(&self.spend_root_hash, &derived.one_time_salt);

        if note.commitment(&expected_owner_pk) != output.commitment {
            return Ok(None);
        }

        Ok(Some((note, expected_owner_pk)))
    }
}

/// Master wallet keys derived deterministically from a 64-byte BIP-39 seed.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct StealthWalletKeys {
    /// 64-byte ML-KEM-1024 deterministic seed `(d || z)` per FIPS 203.
    mlkem_seed: [u8; 64],
    /// Canonical 5-element Goldilocks master spend secret (proven in-circuit inside Triton VM).
    spend_secret: ZkDigest,
}

impl StealthWalletKeys {
    /// Deterministically derive ML-KEM-1024 and spend secret from BIP-39 seed using
    /// BLAKE3-256 and SHA3-512.
    pub fn from_master_seed(seed: &[u8]) -> Self {
        let mut s3_mlkem = Sha3_512::new();
        s3_mlkem.update(b"SKERV_WALLET_MLKEM1024_SHA3_V3");
        s3_mlkem.update(seed);
        let mut s3_m = s3_mlkem.finalize();

        let mut b3_d = Hash::blake3_domain(b"SKERV_WALLET_MLKEM1024_D_V3", seed).0;
        let mut b3_z = Hash::blake3_domain(b"SKERV_WALLET_MLKEM1024_Z_V3", seed).0;
        let mut mlkem_seed = [0u8; 64];
        for i in 0..32 {
            mlkem_seed[i] = b3_d[i] ^ s3_m[i];
            mlkem_seed[32 + i] = b3_z[i] ^ s3_m[32 + i];
        }
        s3_m.zeroize();
        b3_d.zeroize();
        b3_z.zeroize();

        let mut s3_spend = Sha3_512::new();
        s3_spend.update(b"SKERV_WALLET_SPEND_SHA3_V4");
        s3_spend.update(seed);
        let mut s3_sp = s3_spend.finalize();

        let mut b3_sp_h = blake3::Hasher::new();
        b3_sp_h.update(b"SKERV_WALLET_SPEND_B3_V4");
        b3_sp_h.update(seed);
        let mut raw_spend = [0u8; 40];
        b3_sp_h.finalize_xof().fill(&mut raw_spend);
        for i in 0..40 {
            raw_spend[i] ^= s3_sp[i];
        }
        s3_sp.zeroize();
        let spend_secret = bytes40_to_canonical_zk(&raw_spend);
        raw_spend.zeroize();

        Self {
            mlkem_seed,
            spend_secret,
        }
    }

    /// Export watch-only `StealthViewKeys` (does not expose `spend_secret`).
    pub fn view_keys(&self) -> StealthViewKeys {
        let spend_root_hash = digest_to_zk(zk_spend_root(self.spend_secret_digest()));
        StealthViewKeys {
            mlkem_seed: self.mlkem_seed,
            spend_root_hash,
        }
    }

    /// Build a pre-expanded batch scanner.
    pub fn scanner(&self) -> StealthScanner {
        self.view_keys().scanner()
    }

    /// Return the wallet's canonical secret `spend_secret` `Digest` for private proving.
    pub fn spend_secret_digest(&self) -> Digest {
        zk_to_digest(&self.spend_secret)
            .unwrap_or_else(|| bytes40_to_canonical_digest(&self.spend_secret.to_bytes()))
    }

    /// Return canonical spend secret `ZkDigest` (kept in local RAM).
    pub fn spend_secret_zk(&self) -> ZkDigest {
        self.spend_secret
    }

    /// Derive the public ML-KEM-1024 `StealthAddress` for receiving funds.
    pub fn public_address(&self) -> StealthAddress {
        self.view_keys().public_address()
    }

    /// Scan a stealth output and decrypt the note if addressed to this wallet.
    pub fn try_scan_output(
        &self,
        output: &StealthOutputData,
    ) -> Result<Option<(NotePlaintext, ZkDigest, ZkDigest)>, StealthError> {
        Ok(self
            .view_keys()
            .try_scan_output(output)?
            .map(|(note, owner_pk)| (note, owner_pk, self.spend_secret)))
    }
}

/// Derive the unlinkable one-time public key committed into the note (`zk_owner_pk`).
pub fn derive_one_time_owner_pk(
    spend_root_hash: &ZkDigest,
    one_time_salt: &ZkDigest,
) -> ZkDigest {
    let sr = zk_to_digest(spend_root_hash)
        .unwrap_or_else(|| bytes40_to_canonical_digest(&spend_root_hash.to_bytes()));
    let salt = zk_to_digest(one_time_salt)
        .unwrap_or_else(|| bytes40_to_canonical_digest(&one_time_salt.to_bytes()));
    digest_to_zk(zk_owner_pk(sr, salt))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mlkem1024_dual_aead_and_view_only() {
        let alice = StealthWalletKeys::from_master_seed(b"alice-deterministic-seed-material-32b");
        let bob = StealthWalletKeys::from_master_seed(b"bob-deterministic-seed-material-32b!!");

        let bob_addr = bob.public_address();
        assert_eq!(bob_addr.kem_ek_bytes.len(), MLKEM1024_EK_LEN);
        let encoded = bob_addr.encode();
        let decoded = StealthAddress::decode(&encoded).expect("address decode");
        assert_eq!(bob_addr, decoded);

        let (output, sent_note, _) = decoded
            .create_stealth_output(500_000_000, 120)
            .expect("create stealth output");
        assert_eq!(output.kem_ciphertext.len(), MLKEM1024_CT_LEN);
        assert_eq!(output.encrypted_note.len(), NOTE_CIPHERTEXT_FIXED_LEN);

        let recovered = bob
            .try_scan_output(&output)
            .expect("scan")
            .expect("bob should recover his note");
        assert_eq!(recovered.0.amount, 500_000_000);
        assert_eq!(recovered.0.unlock_height, 120);
        assert_eq!(recovered.0.randomness, sent_note.randomness);

        let vk_str = bob.view_keys().encode();
        let vk = StealthViewKeys::decode(&vk_str).expect("view key decode");
        assert_eq!(vk.public_address(), bob_addr);
        let (view_note, _) = vk.try_scan_output(&output).unwrap().expect("view key scan");
        assert_eq!(view_note.amount, 500_000_000);

        // Flipping 1 bit in ML-KEM ciphertext OR commitment breaks recovery
        let mut tamper_mlkem = output.clone();
        tamper_mlkem.kem_ciphertext[0] ^= 0x01;
        assert!(bob.try_scan_output(&tamper_mlkem).unwrap().is_none());

        let mut tamper_commit = output.clone();
        tamper_commit.commitment.0[0] ^= 0xFF;
        assert!(bob.try_scan_output(&tamper_commit).unwrap().is_none());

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
        let aes_key =
            hex::decode("0100000000000000000000000000000000000000000000000000000000000000")
                .unwrap();
        let aes_nonce_bytes: [u8; 12] = hex::decode("030000000000000000000000")
            .unwrap()
            .try_into()
            .unwrap();
        let aes = Aes256GcmSiv::new_from_slice(&aes_key).unwrap();
        let ct_empty = aes
            .encrypt(
                &AesNonce::from(aes_nonce_bytes),
                Payload { msg: b"", aad: b"" },
            )
            .unwrap();
        assert_eq!(hex::encode(&ct_empty), "07f5f4169bbf55a8400cd47ea6fd400f");
        let ct_8b = aes
            .encrypt(
                &AesNonce::from(aes_nonce_bytes),
                Payload {
                    msg: b"\x01\x00\x00\x00\x00\x00\x00\x00",
                    aad: b"",
                },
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
            .encrypt(
                &XNonce::from(x_nonce),
                Payload {
                    msg: x_pt.as_slice(),
                    aad: &x_aad,
                },
            )
            .unwrap();
        assert_eq!(hex::encode(&x_ct), x_expected_hex);

        // 5. FIPS 203 ML-KEM-1024 Deterministic KeyGen + Implicit Rejection
        let mlkem_dk1 = MlKemDk::<MlKem1024>::from_seed([0x42u8; 64].into());
        let mlkem_dk2 = MlKemDk::<MlKem1024>::from_seed([0x42u8; 64].into());
        assert_eq!(
            mlkem_dk1.encapsulation_key().to_bytes().as_slice(),
            mlkem_dk2.encapsulation_key().to_bytes().as_slice()
        );
        assert_eq!(
            mlkem_dk1.encapsulation_key().to_bytes().len(),
            MLKEM1024_EK_LEN
        );
        let (ct, ss) = mlkem_dk1.encapsulation_key().encapsulate();
        assert_eq!(mlkem_dk1.decapsulate(&ct).as_slice(), ss.as_slice());
        let mut bad_ct_bytes = ct.as_slice().to_vec();
        bad_ct_bytes[0] ^= 0x01;
        let bad_ct: MlKemCiphertext<MlKem1024> = bad_ct_bytes.as_slice().try_into().unwrap();
        assert_ne!(mlkem_dk1.decapsulate(&bad_ct).as_slice(), ss.as_slice());
    }

    #[test]
    fn test_stealth_roundtrip_and_base58_size() {
        let bob = StealthWalletKeys::from_master_seed(b"bench-bob-seed-material-32bytes!");
        let bob_addr = bob.public_address();
        let encoded = bob_addr.encode();
        assert!(encoded.starts_with("skrv1"));
        assert!(encoded.len() < 2_300);
        assert_eq!(StealthAddress::decode(&encoded).unwrap(), bob_addr);

        let scanner = bob.scanner();
        let (output, _, _) = bob_addr.create_stealth_output(123_456_789, 100).unwrap();
        assert_eq!(output.kem_ciphertext.len(), MLKEM1024_CT_LEN);
        assert_eq!(output.encrypted_note.len(), NOTE_CIPHERTEXT_FIXED_LEN);
        assert!(scanner.try_scan_output(&output).unwrap().is_some());

        let fp = bob_addr.fingerprint();
        assert_eq!(fp.len(), 19);
        assert_eq!(fp.chars().filter(|&c| c == '-').count(), 3);
        assert_eq!(fp, StealthAddress::decode(&encoded).unwrap().fingerprint());

        let alice = StealthWalletKeys::from_master_seed(b"bench-alice-seed-material-32byt!");
        assert_ne!(fp, alice.public_address().fingerprint());

        // Testnet vs mainnet address prefix separation
        let t_enc = bob_addr.encode_for_network(true);
        assert!(t_enc.starts_with("skrvt1"));
        assert!(StealthAddress::decode(&t_enc).is_err());
        assert_eq!(StealthAddress::decode_for_network(&t_enc, true).unwrap(), bob_addr);

        // Reject out-of-bounds note amounts and mod-P unlock_height
        assert!(matches!(
            bob_addr.create_stealth_output(EXACT_MAX_SUPPLY + 1, 100),
            Err(StealthError::InvalidNoteBounds)
        ));
        assert!(matches!(
            bob_addr.create_stealth_output(100, BFieldElement::P),
            Err(StealthError::InvalidNoteBounds)
        ));

        // Reject malformed ML-KEM-1024 public key coefficients (>= 3329) even with valid checksum
        let bad_addr = StealthAddress {
            kem_ek_bytes: vec![0xFF; MLKEM1024_EK_LEN],
            spend_root_hash: bob_addr.spend_root_hash,
        };
        assert!(matches!(
            StealthAddress::decode(&bad_addr.encode()),
            Err(StealthError::InvalidEncapsulationKey)
        ));

        // Spoofed Goldilocks mod-P deposit (amount = P reduces to 0 in commitment) MUST be rejected by scanner
        let ek_arr: ml_kem::Key<MlKemEk<MlKem1024>> =
            bob_addr.kem_ek_bytes.as_slice().try_into().unwrap();
        let mlkem_ek = MlKemEk::<MlKem1024>::new(&ek_arr).unwrap();
        let (mlkem_ct, ss) = mlkem_ek.encapsulate();
        let kem_ct = mlkem_ct.as_slice().to_vec();
        let derived = combine_kem_secrets(ss.as_ref(), &kem_ct);
        let owner_pk = derive_one_time_owner_pk(&bob_addr.spend_root_hash, &derived.one_time_salt);
        let spoof_note = NotePlaintext {
            amount: BFieldElement::P, // reduces mod P to 0!
            randomness: bytes40_to_canonical_zk(&[3u8; 40]),
            unlock_height: 50,
            one_time_salt: derived.one_time_salt,
        };
        let commitment = spoof_note.commitment(&owner_pk);
        let nonce_bytes = [0x11u8; 24];
        let aad = note_aead_aad(&commitment, derived.view_tag, &kem_ct);
        let ser = bincode::serde::encode_to_vec(&spoof_note, bincode::config::standard()).unwrap();
        let mut padded = [0u8; NOTE_PLAINTEXT_PADDED_LEN];
        padded[..2].copy_from_slice(&(ser.len() as u16).to_le_bytes());
        padded[2..2 + ser.len()].copy_from_slice(&ser);
        let inner_ct = Aes256GcmSiv::new_from_slice(&derived.k_aes256)
            .unwrap()
            .encrypt(
                &AesNonce::from(derive_inner_aes_nonce(&nonce_bytes, &derived.aes_nonce_mask)),
                Payload {
                    msg: padded.as_slice(),
                    aad: &aad,
                },
            )
            .unwrap();
        let enc_note = XChaCha20Poly1305::new_from_slice(&derived.k_xchacha20)
            .unwrap()
            .encrypt(
                &XNonce::from(nonce_bytes),
                Payload {
                    msg: inner_ct.as_slice(),
                    aad: &aad,
                },
            )
            .unwrap();
        let spoof_out = StealthOutputData {
            commitment,
            view_tag: derived.view_tag,
            kem_ciphertext: kem_ct,
            aead_nonce: nonce_bytes,
            encrypted_note: enc_note,
        };
        assert!(scanner.try_scan_output(&spoof_out).unwrap().is_none());
    }
}
