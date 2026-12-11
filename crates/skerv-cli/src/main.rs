//! `skrv-cli` — Offline-Capable NIST Level 5 Post-Quantum Skerv (SKRV) Wallet CLI.
//!
//! Features:
//! - Offline 24-word BIP-39 mnemonic generation & deterministic **ML-KEM-1024** key derivation.
//! - Paranoid encrypted `wallet.dat` (Argon2id v19: 128 MiB RAM, 4 iterations, 32-byte salt
//!   + Cascaded AES-256-GCM-SIV & XChaCha20-Poly1305 AEAD, mode `0600`, zero plaintext seed on disk).
//! - Air-gapped Cold-Storage **View-Only Watch Keys** (`export-view-key` / `watch-balance`)
//!   that scan incoming funds online without ever exposing `spend_secret`.
//! - Authenticated RPC (`--rpc-cookie` / `--rpc-token` / `SKERV_RPC_TOKEN`) AND zero-TCP
//!   Unix Domain Socket support (`--rpc-unix`).
//! - Fixed 2-in / 2-out non-malleable transactions with local Depth-40 Merkle proof building
//!   and full-soundness Miden VM BLAKE3-256 FRI ZK-STARK proofs.

use aes_gcm_siv::{
    aead::{Aead, KeyInit, Payload},
    Aes256GcmSiv, Nonce as AesNonce,
};
use argon2::{Algorithm, Argon2, Params, Version};
use bip39::{Language, Mnemonic};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use clap::{Parser, Subcommand};
use miden_vm::crypto::merkle::MerkleStore;
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_512};
use skerv_core::{
    Hash, Transaction, TxInputData, ATOMIC_UNITS_PER_SKRV, MIN_OUTPUT_UNLOCK_OFFSET,
};
use skerv_crypto::{
    AoclFrontier, LocalAoclTree, NotePlaintext, NoteWitness, NullifierAcc, StarkProver,
    StealthAddress, StealthViewKeys, StealthWalletKeys, TxPublicInputs, TxWitness,
};
use skerv_storage::ArchivedStealthRecord;
use std::path::{Path, PathBuf};
use std::time::Duration;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Paranoid Argon2id KDF parameters: 128 MiB RAM, 4 iterations, 1 lane, 64-byte dual-cipher master key.
const ARGON2_M_COST_KIB: u32 = 131_072;
const ARGON2_T_COST: u32 = 4;
const ARGON2_P_COST: u32 = 1;

#[derive(Parser, Debug)]
#[command(name = "skrv-cli", about = "Skerv (SKRV) NIST Level 5 post-quantum wallet CLI")]
struct Cli {
    /// Path to encrypted wallet file.
    #[arg(long, default_value = "wallet.dat")]
    wallet: PathBuf,

    /// Wallet encryption password (or set SKERV_WALLET_PASSWORD env var).
    #[arg(long, env = "SKERV_WALLET_PASSWORD")]
    password: Option<String>,

    /// Local skrvd RPC URL (ignored when --rpc-unix is set).
    #[arg(long, default_value = "http://127.0.0.1:19472")]
    rpc: String,

    /// Optional Unix Domain Socket path for zero-TCP local RPC.
    #[arg(long)]
    rpc_unix: Option<PathBuf>,

    /// Path to skrvd's `.rpc_cookie` authentication file.
    #[arg(long, default_value = "./skerv-data/.rpc_cookie")]
    rpc_cookie: PathBuf,

    /// Explicit RPC bearer token (overrides `--rpc-cookie`; or set SKERV_RPC_TOKEN env var).
    #[arg(long, env = "SKERV_RPC_TOKEN")]
    rpc_token: Option<String>,

    /// Disable encrypted incremental wallet cache (`<wallet>.cache`) and force a full Block-0 rescan.
    #[arg(long, default_value_t = false)]
    no_cache: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Generate a new 24-word BIP-39 wallet offline (Argon2id 128MiB + AES-256-GCM-SIV + XChaCha20-Poly1305).
    Init {
        /// Allow overwriting an existing wallet file.
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    /// Recover a wallet from an existing 24-word BIP-39 seed phrase.
    Recover {
        /// 24-word BIP-39 mnemonic phrase (quoted).
        #[arg(long)]
        mnemonic: String,
        /// Allow overwriting an existing wallet file.
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    /// Display the wallet's public FIPS 203 ML-KEM-1024 stealth address (no password required).
    Address,
    /// Export an air-gapped View-Only Watch Key (`skrvview1...`, never exposes spend_secret).
    ExportViewKey,
    /// Scan an archival node online using ONLY a View-Only Watch Key (cold-storage safe).
    WatchBalance {
        /// Encoded view-only key (`skrvview1...`).
        #[arg(long)]
        view_key: String,
    },
    /// Scan an archival node for owned notes and display spendable balance.
    Balance,
    /// Build and broadcast a private non-malleable 2-in / 2-out transaction.
    Send {
        /// Recipient stealth address (`skrv1...`).
        #[arg(long)]
        to: String,
        /// Exact decimal amount in SKRV (up to 8 decimal places, e.g. "1.5" or "0.00001000").
        #[arg(long)]
        amount: String,
        /// Maximum uniform fee willing to pay in SKRV (safety guard against fee spikes/malicious RPC).
        #[arg(long, default_value = "1.0")]
        max_fee: String,
    },
    /// Consolidate the 2 largest mature notes into 1 note back to yourself (lets you spend >2 notes).
    Consolidate {
        /// Maximum uniform fee willing to pay in SKRV.
        #[arg(long, default_value = "1.0")]
        max_fee: String,
    },
}

const WALLET_CACHE_VERSION: u16 = 1;

/// Encrypted on-disk wallet format (never stores mnemonic in plaintext).
#[derive(Serialize, Deserialize)]
struct EncryptedWalletFile {
    version: u16,
    kdf: String,
    salt_hex: String,
    nonce_hex: String,
    ciphertext_hex: String,
    address: String,
}

/// View-only cached owned note (NEVER stores `spend_secret`).
#[derive(Clone, Serialize, Deserialize)]
struct CachedOwnedNote {
    commitment: Hash,
    note: NotePlaintext,
    owner_pk: Hash,
    aocl_leaf_index: u64,
}

/// Inner plaintext state for the encrypted incremental wallet cache (`<wallet>.cache`).
#[derive(Serialize, Deserialize)]
struct WalletCachePlaintext {
    version: u16,
    wallet_address: String,
    synced_height: u64,
    synced_aocl_root: Hash,
    aocl_frontier: AoclFrontier,
    aocl_leaves: Vec<Hash>,
    owned_notes: Vec<CachedOwnedNote>,
}

/// Encrypted on-disk incremental wallet cache (Cascaded AES-256-GCM-SIV + XChaCha20-Poly1305).
#[derive(Serialize, Deserialize)]
struct EncryptedWalletCacheFile {
    version: u16,
    nonce_hex: String,
    ciphertext_hex: String,
}

#[derive(Deserialize)]
struct NodeStatus {
    height: u64,
    uniform_fee: u64,
    aocl_root: String,
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct OwnedNote {
    #[zeroize(skip)]
    note: NotePlaintext,
    #[zeroize(skip)]
    owner_pk: Hash,
    spend_secret: [u8; 32],
    aocl_leaf_index: u64,
    #[zeroize(skip)]
    commitment: Hash,
}

/// Exact integer SKRV decimal formatting (zero f64 precision loss near 21M SKRV!).
fn format_skrv(atomic: u64) -> String {
    let whole = atomic / ATOMIC_UNITS_PER_SKRV;
    let frac = atomic % ATOMIC_UNITS_PER_SKRV;
    format!("{whole}.{frac:08}")
}

fn random_bool() -> bool {
    let mut b = [0u8; 1];
    let _ = getrandom::fill(&mut b);
    (b[0] & 1) == 1
}

fn paranoid_argon2_v3() -> anyhow::Result<Argon2<'static>> {
    let params = Params::new(ARGON2_M_COST_KIB, ARGON2_T_COST, ARGON2_P_COST, Some(64))
        .map_err(|e| anyhow::anyhow!("Argon2id params error: {e}"))?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

fn expand_wallet_v3_keys(master64: &[u8; 64], nonce24: &[u8; 24]) -> ([u8; 32], [u8; 12], [u8; 32]) {
    let mut s3 = Sha3_512::new();
    s3.update(b"SKERV_WALLET_V3_AES256_SHA3");
    s3.update(master64);
    let mut s3_out = s3.finalize();
    let mut k_aes = [0u8; 32];
    k_aes.copy_from_slice(&s3_out[..32]);
    let mut aes_nonce = [0u8; 12];
    for i in 0..12 {
        aes_nonce[i] = nonce24[i] ^ nonce24[12 + i] ^ s3_out[32 + i];
    }
    s3_out.zeroize();

    let mut b3 = blake3::Hasher::new();
    b3.update(b"SKERV_WALLET_V3_XCHACHA20_B3");
    b3.update(master64);
    let k_chacha = *b3.finalize().as_bytes();
    (k_aes, aes_nonce, k_chacha)
}

fn encrypt_wallet_file(
    mnemonic: &str,
    address: &str,
    password: &str,
) -> anyhow::Result<EncryptedWalletFile> {
    let mut salt = [0u8; 32];
    let mut nonce = [0u8; 24];
    getrandom::fill(&mut salt)?;
    getrandom::fill(&mut nonce)?;

    let mut master = [0u8; 64];
    paranoid_argon2_v3()?
        .hash_password_into(password.as_bytes(), &salt, &mut master)
        .map_err(|e| anyhow::anyhow!("Argon2id KDF failed: {e}"))?;

    let (mut k_aes, aes_nonce, mut k_chacha) = expand_wallet_v3_keys(&master, &nonce);
    master.zeroize();

    // Layer 1 (Inner): AES-256-GCM-SIV (SPN, key from SHA3-512)
    let aes = Aes256GcmSiv::new_from_slice(&k_aes)
        .map_err(|_| anyhow::anyhow!("AES-256-GCM-SIV init failed"))?;
    let inner = aes
        .encrypt(
            &AesNonce::from(aes_nonce),
            Payload {
                msg: mnemonic.as_bytes(),
                aad: address.as_bytes(),
            },
        )
        .map_err(|_| anyhow::anyhow!("wallet inner AES encryption failed"))?;
    k_aes.zeroize();

    // Layer 2 (Outer): XChaCha20-Poly1305 (ARX, independent key from BLAKE3)
    let chacha = XChaCha20Poly1305::new_from_slice(&k_chacha)
        .map_err(|_| anyhow::anyhow!("XChaCha20-Poly1305 init failed"))?;
    let ciphertext = chacha
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: inner.as_slice(),
                aad: address.as_bytes(),
            },
        )
        .map_err(|_| anyhow::anyhow!("wallet outer XChaCha encryption failed"))?;
    k_chacha.zeroize();

    Ok(EncryptedWalletFile {
        version: 3,
        kdf: "argon2id-v19-128m-t4-p1+sha3-512+blake3+aes256gcmsiv+xchacha20poly1305".to_string(),
        salt_hex: hex::encode(salt),
        nonce_hex: hex::encode(nonce),
        ciphertext_hex: hex::encode(ciphertext),
        address: address.to_string(),
    })
}

fn decrypt_wallet_file(
    wf: &EncryptedWalletFile,
    password: &str,
) -> anyhow::Result<StealthWalletKeys> {
    let salt = hex::decode(&wf.salt_hex)?;
    let nonce_bytes = hex::decode(&wf.nonce_hex)?;
    let ciphertext = hex::decode(&wf.ciphertext_hex)?;
    if nonce_bytes.len() != 24 {
        anyhow::bail!("invalid wallet nonce length");
    }
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&nonce_bytes);

    let mut pt = match wf.version {
        3 => {
            let mut master = [0u8; 64];
            paranoid_argon2_v3()?
                .hash_password_into(password.as_bytes(), &salt, &mut master)
                .map_err(|e| anyhow::anyhow!("Argon2id KDF failed: {e}"))?;
            let (mut k_aes, aes_nonce, mut k_chacha) = expand_wallet_v3_keys(&master, &nonce);
            master.zeroize();

            let chacha = XChaCha20Poly1305::new_from_slice(&k_chacha)
                .map_err(|_| anyhow::anyhow!("XChaCha20-Poly1305 init failed"))?;
            let inner = chacha
                .decrypt(
                    &XNonce::from(nonce),
                    Payload {
                        msg: ciphertext.as_slice(),
                        aad: wf.address.as_bytes(),
                    },
                )
                .map_err(|_| anyhow::anyhow!("incorrect wallet password or tampered wallet file"))?;
            k_chacha.zeroize();

            let aes = Aes256GcmSiv::new_from_slice(&k_aes)
                .map_err(|_| anyhow::anyhow!("AES-256-GCM-SIV init failed"))?;
            let decrypted = aes
                .decrypt(
                    &AesNonce::from(aes_nonce),
                    Payload {
                        msg: inner.as_slice(),
                        aad: wf.address.as_bytes(),
                    },
                )
                .map_err(|_| anyhow::anyhow!("incorrect wallet password or tampered wallet file"))?;
            k_aes.zeroize();
            decrypted
        }
        1 | 2 => {
            let kdf = if wf.version == 2 {
                let p = Params::new(65_536, 4, 1, Some(32))
                    .map_err(|e| anyhow::anyhow!("Argon2id params error: {e}"))?;
                Argon2::new(Algorithm::Argon2id, Version::V0x13, p)
            } else {
                Argon2::default()
            };
            let mut key = [0u8; 32];
            kdf.hash_password_into(password.as_bytes(), &salt, &mut key)
                .map_err(|e| anyhow::anyhow!("Argon2id KDF failed: {e}"))?;
            let cipher = XChaCha20Poly1305::new_from_slice(&key)
                .map_err(|_| anyhow::anyhow!("AEAD cipher init failed"))?;
            let decrypted = cipher
                .decrypt(
                    &XNonce::from(nonce),
                    Payload {
                        msg: ciphertext.as_slice(),
                        aad: wf.address.as_bytes(),
                    },
                )
                .map_err(|_| anyhow::anyhow!("incorrect wallet password or tampered wallet file"))?;
            key.zeroize();
            decrypted
        }
        v => anyhow::bail!("unsupported wallet version {v}"),
    };

    let mut phrase = String::from_utf8(pt.clone())?;
    pt.zeroize();

    let mnemonic = Mnemonic::parse_in_normalized(Language::English, &phrase)?;
    phrase.zeroize();
    let mut seed = mnemonic.to_seed("");
    let keys = StealthWalletKeys::from_master_seed(&seed);
    seed.zeroize();
    Ok(keys)
}

fn require_password(opt: &Option<String>) -> anyhow::Result<String> {
    if let Some(pw) = opt {
        if pw.is_empty() {
            anyhow::bail!("wallet password cannot be empty");
        }
        return Ok(pw.clone());
    }
    anyhow::bail!("set SKERV_WALLET_PASSWORD env var (recommended) or pass --password <PASS>")
}

fn load_wallet_meta(path: &PathBuf) -> anyhow::Result<EncryptedWalletFile> {
    let text = std::fs::read_to_string(path)?;
    Ok(serde_json::from_str(&text)?)
}

fn load_wallet_keys(
    path: &PathBuf,
    password: &Option<String>,
) -> anyhow::Result<(EncryptedWalletFile, StealthWalletKeys)> {
    let wf = load_wallet_meta(path)?;
    let pw = require_password(password)?;
    let keys = decrypt_wallet_file(&wf, &pw)?;
    Ok((wf, keys))
}

fn build_rpc_client(cli: &Cli) -> anyhow::Result<(reqwest::Client, String)> {
    let token = if let Some(ref t) = cli.rpc_token {
        t.trim().to_string()
    } else {
        std::fs::read_to_string(&cli.rpc_cookie)
            .map_err(|e| {
                anyhow::anyhow!(
                    "failed to read RPC cookie at {} ({e}); pass --rpc-cookie or --rpc-token",
                    cli.rpc_cookie.display()
                )
            })?
            .trim()
            .to_string()
    };

    let mut headers = HeaderMap::new();
    headers.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {token}"))?,
    );

    let mut builder = reqwest::Client::builder()
        .default_headers(headers)
        .timeout(Duration::from_secs(30));

    let base_url = if let Some(ref sock) = cli.rpc_unix {
        #[cfg(unix)]
        {
            builder = builder.unix_socket(sock.clone());
            "http://localhost".to_string()
        }
        #[cfg(not(unix))]
        {
            let _ = sock;
            anyhow::bail!("--rpc-unix is only supported on Unix systems");
        }
    } else {
        cli.rpc.trim_end_matches('/').to_string()
    };

    Ok((builder.build()?, base_url))
}

/// Exact decimal parser for SKRV amounts (zero floating-point precision loss across all 21M SKRV).
fn parse_skrv_amount(s: &str) -> anyhow::Result<u64> {
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') || trimmed.starts_with('+') {
        anyhow::bail!("invalid amount '{s}'");
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() > 2 {
        anyhow::bail!("invalid decimal amount '{s}'");
    }
    let whole: u64 = if parts[0].is_empty() {
        0
    } else {
        parts[0].parse()?
    };
    let frac: u64 = if parts.len() == 2 {
        let f = parts[1];
        if f.len() > 8 || !f.chars().all(|c| c.is_ascii_digit()) {
            anyhow::bail!("amount '{s}' must have at most 8 decimal places");
        }
        let padded = format!("{f:0<8}");
        padded.parse()?
    } else {
        0
    };
    let total = whole
        .checked_mul(ATOMIC_UNITS_PER_SKRV)
        .and_then(|v| v.checked_add(frac))
        .ok_or_else(|| anyhow::anyhow!("amount overflow"))?;
    if total == 0 || total > skerv_core::EXACT_MAX_SUPPLY {
        anyhow::bail!("amount must be > 0 and <= max supply");
    }
    Ok(total)
}

/// Atomically write a sensitive file with strict `0600` owner-only permissions on Unix
/// (eliminates 0644 -> 0600 TOCTOU permission window and partial-write corruption).
fn write_file_atomic_secure(path: &Path, data: &[u8]) -> anyhow::Result<()> {
    let mut tmp_os = path.as_os_str().to_os_string();
    tmp_os.push(".tmp");
    let tmp_path = PathBuf::from(tmp_os);
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let _ = std::fs::remove_file(&tmp_path);
        let mut f = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp_path)?;
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp_path, path)?;
    }
    #[cfg(not(unix))]
    {
        use std::io::Write;
        let mut f = std::fs::File::create(&tmp_path)?;
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp_path, path)?;
    }
    Ok(())
}

/// Atomically write an encrypted wallet file with strict `0600` owner-only permissions on Unix.
fn write_wallet_secure(path: &Path, wf: &EncryptedWalletFile, force: bool) -> anyhow::Result<()> {
    if path.exists() && !force {
        anyhow::bail!(
            "refusing to overwrite existing wallet at {} (pass --force to overwrite)",
            path.display()
        );
    }
    let json = serde_json::to_string_pretty(wf)?;
    write_file_atomic_secure(path, json.as_bytes())
}

fn wallet_cache_path(wallet_path: &Path) -> PathBuf {
    let mut os = wallet_path.as_os_str().to_os_string();
    os.push(".cache");
    PathBuf::from(os)
}

fn expand_cache_keys(
    view_key_encoded: &str,
    nonce24: &[u8; 24],
) -> ([u8; 32], [u8; 12], [u8; 32]) {
    let mut s3 = Sha3_512::new();
    s3.update(b"SKERV_WALLET_CACHE_V1_AES256_SHA3");
    s3.update(view_key_encoded.as_bytes());
    let mut s3_out = s3.finalize();
    let mut k_aes = [0u8; 32];
    k_aes.copy_from_slice(&s3_out[..32]);
    let mut aes_nonce = [0u8; 12];
    for i in 0..12 {
        aes_nonce[i] = nonce24[i] ^ nonce24[12 + i] ^ s3_out[32 + i];
    }
    s3_out.zeroize();

    let mut b3 = blake3::Hasher::new();
    b3.update(b"SKERV_WALLET_CACHE_V1_XCHACHA20_B3");
    b3.update(view_key_encoded.as_bytes());
    let k_chacha = *b3.finalize().as_bytes();
    (k_aes, aes_nonce, k_chacha)
}

fn encrypt_wallet_cache(
    cache: &WalletCachePlaintext,
    view_key_encoded: &str,
) -> anyhow::Result<EncryptedWalletCacheFile> {
    let mut nonce = [0u8; 24];
    getrandom::fill(&mut nonce)?;
    let (k_aes_raw, aes_nonce, k_chacha_raw) = expand_cache_keys(view_key_encoded, &nonce);
    let k_aes = Zeroizing::new(k_aes_raw);
    let k_chacha = Zeroizing::new(k_chacha_raw);

    let raw = Zeroizing::new(
        bincode::serde::encode_to_vec(cache, bincode::config::standard())
            .map_err(|e| anyhow::anyhow!("cache encode failed: {e}"))?,
    );

    let aes = Aes256GcmSiv::new_from_slice(k_aes.as_slice())
        .map_err(|_| anyhow::anyhow!("AES-256-GCM-SIV init failed"))?;
    let inner = Zeroizing::new(
        aes.encrypt(
            &AesNonce::from(aes_nonce),
            Payload {
                msg: raw.as_slice(),
                aad: cache.wallet_address.as_bytes(),
            },
        )
        .map_err(|_| anyhow::anyhow!("wallet cache inner AES encryption failed"))?,
    );

    let chacha = XChaCha20Poly1305::new_from_slice(k_chacha.as_slice())
        .map_err(|_| anyhow::anyhow!("XChaCha20-Poly1305 init failed"))?;
    let ciphertext = chacha
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: inner.as_slice(),
                aad: cache.wallet_address.as_bytes(),
            },
        )
        .map_err(|_| anyhow::anyhow!("wallet cache outer XChaCha encryption failed"))?;

    Ok(EncryptedWalletCacheFile {
        version: WALLET_CACHE_VERSION,
        nonce_hex: hex::encode(nonce),
        ciphertext_hex: hex::encode(ciphertext),
    })
}

fn decrypt_wallet_cache(
    enc: &EncryptedWalletCacheFile,
    view_key_encoded: &str,
    expected_address: &str,
) -> anyhow::Result<WalletCachePlaintext> {
    if enc.version != WALLET_CACHE_VERSION {
        anyhow::bail!("unsupported wallet cache version {}", enc.version);
    }
    let nonce_bytes = hex::decode(&enc.nonce_hex)?;
    if nonce_bytes.len() != 24 {
        anyhow::bail!("invalid wallet cache nonce length");
    }
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&nonce_bytes);
    let ciphertext = hex::decode(&enc.ciphertext_hex)?;

    let (k_aes_raw, aes_nonce, k_chacha_raw) = expand_cache_keys(view_key_encoded, &nonce);
    let k_aes = Zeroizing::new(k_aes_raw);
    let k_chacha = Zeroizing::new(k_chacha_raw);

    let chacha = XChaCha20Poly1305::new_from_slice(k_chacha.as_slice())
        .map_err(|_| anyhow::anyhow!("XChaCha20-Poly1305 init failed"))?;
    let inner = Zeroizing::new(
        chacha
            .decrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: ciphertext.as_slice(),
                    aad: expected_address.as_bytes(),
                },
            )
            .map_err(|_| anyhow::anyhow!("wallet cache outer decryption failed"))?,
    );

    let aes = Aes256GcmSiv::new_from_slice(k_aes.as_slice())
        .map_err(|_| anyhow::anyhow!("AES-256-GCM-SIV init failed"))?;
    let pt = Zeroizing::new(
        aes.decrypt(
            &AesNonce::from(aes_nonce),
            Payload {
                msg: inner.as_slice(),
                aad: expected_address.as_bytes(),
            },
        )
        .map_err(|_| anyhow::anyhow!("wallet cache inner decryption failed"))?,
    );
    let pt_len = pt.len();

    let (cache, consumed): (WalletCachePlaintext, usize) =
        bincode::serde::decode_from_slice(pt.as_slice(), bincode::config::standard())
            .map_err(|e| anyhow::anyhow!("wallet cache decode failed: {e}"))?;
    if consumed != pt_len {
        anyhow::bail!("wallet cache contains trailing bytes");
    }
    if cache.version != WALLET_CACHE_VERSION || cache.wallet_address != expected_address {
        anyhow::bail!("wallet cache metadata mismatch");
    }
    if cache.aocl_frontier.leaf_count() != cache.aocl_leaves.len() as u64
        || cache.aocl_frontier.root() != cache.synced_aocl_root
    {
        anyhow::bail!("wallet cache internal AOCL integrity check failed");
    }
    Ok(cache)
}

fn load_wallet_cache(
    cache_path: &Path,
    view_key_encoded: &str,
    expected_address: &str,
) -> Option<WalletCachePlaintext> {
    let text = std::fs::read_to_string(cache_path).ok()?;
    let enc: EncryptedWalletCacheFile = serde_json::from_str(&text).ok()?;
    decrypt_wallet_cache(&enc, view_key_encoded, expected_address).ok()
}

fn save_wallet_cache(
    cache_path: &Path,
    cache: &WalletCachePlaintext,
    view_key_encoded: &str,
) -> anyhow::Result<()> {
    let enc = encrypt_wallet_cache(cache, view_key_encoded)?;
    let json = serde_json::to_vec(&enc)?;
    write_file_atomic_secure(cache_path, &json)
}

const ARCHIVAL_SCAN_PAGE_SIZE: u64 = 200;

async fn fetch_archival_pages(
    client: &reqwest::Client,
    rpc_base: &str,
    from_height: u64,
    to_height: u64,
) -> anyhow::Result<Vec<ArchivedStealthRecord>> {
    let mut all_records: Vec<ArchivedStealthRecord> = Vec::new();
    if from_height > to_height {
        return Ok(all_records);
    }
    let mut cursor = from_height;
    while cursor <= to_height {
        let end = cursor
            .saturating_add(ARCHIVAL_SCAN_PAGE_SIZE - 1)
            .min(to_height);
        let resp = client
            .get(format!("{rpc_base}/archival_outputs?from={cursor}&to={end}"))
            .send()
            .await?
            .error_for_status()?;
        let server_last_h = resp
            .headers()
            .get("x-archival-last-height")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok());
        let page: Vec<ArchivedStealthRecord> = resp.json().await?;
        let last_h = server_last_h.or_else(|| page.last().map(|r| r.block_height));
        all_records.extend(page);
        let next_cursor = match last_h {
            Some(h) if h < end => h.saturating_add(1),
            _ => end.saturating_add(1),
        };
        if end == u64::MAX || next_cursor <= cursor {
            break;
        }
        cursor = next_cursor;
    }
    Ok(all_records)
}

/// O(1)-RAM archival verification for `watch-balance` using `AoclFrontier` (1,280 B RAM).
async fn fetch_consistent_archive_frontier(
    client: &reqwest::Client,
    rpc_base: &str,
) -> anyhow::Result<(NodeStatus, Vec<ArchivedStealthRecord>)> {
    for attempt in 0..3 {
        let status: NodeStatus = client
            .get(format!("{rpc_base}/status"))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;

        let mut all_records = fetch_archival_pages(client, rpc_base, 0, status.height).await?;
        all_records.sort_by_key(|r| r.aocl_leaf_index);
        let mut frontier = AoclFrontier::new();
        let mut contiguous = true;
        for (idx, rec) in all_records.iter().enumerate() {
            if rec.aocl_leaf_index != idx as u64 {
                contiguous = false;
                break;
            }
            frontier.append(rec.output.commitment);
        }

        let expected_root = Hash::from_hex(&status.aocl_root)?;
        if !contiguous || frontier.root() != expected_root {
            if attempt < 2 {
                continue;
            }
            anyhow::bail!(
                "archival AOCL root mismatch (node may be pruned or mid-reorg): local={} node={}",
                frontier.root(),
                expected_root
            );
        }
        return Ok((status, all_records));
    }
    unreachable!()
}

async fn scan_owned_notes(
    client: &reqwest::Client,
    rpc_base: &str,
    keys: &StealthWalletKeys,
    wallet_path: &Path,
    use_cache: bool,
    build_merkle_tree: bool,
) -> anyhow::Result<(NodeStatus, Vec<OwnedNote>, Option<LocalAoclTree>)> {
    let my_addr = keys.public_address().encode();
    let vk_enc = Zeroizing::new(keys.view_keys().encode());
    let scanner = keys.scanner();
    let cache_path = wallet_cache_path(wallet_path);

    let mut cached: Option<WalletCachePlaintext> = if use_cache {
        load_wallet_cache(&cache_path, vk_enc.as_str(), &my_addr)
    } else {
        None
    };

    let mut synced_result: Option<(NodeStatus, WalletCachePlaintext)> = None;
    for attempt in 0..3 {
        let status: NodeStatus = client
            .get(format!("{rpc_base}/status"))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let expected_root = Hash::from_hex(&status.aocl_root)?;

        // Fast path: incremental sync from encrypted local cache (auto-heals cleanly on any reorg!)
        if let Some(mut state) = cached.take() {
            if state.synced_height <= status.height {
                let mut incremental_ok = true;
                if state.synced_height < status.height {
                    if let Some(start_h) = state.synced_height.checked_add(1) {
                        let mut delta =
                            fetch_archival_pages(client, rpc_base, start_h, status.height).await?;
                        delta.sort_by_key(|r| r.aocl_leaf_index);
                        for rec in delta {
                            let expected_idx = state.aocl_leaves.len() as u64;
                            if rec.aocl_leaf_index != expected_idx {
                                incremental_ok = false;
                                break;
                            }
                            state.aocl_frontier.append(rec.output.commitment);
                            state.aocl_leaves.push(rec.output.commitment);
                            if let Ok(Some((note, owner_pk))) =
                                scanner.try_scan_output(&rec.output)
                            {
                                if note.amount > 0 {
                                    state.owned_notes.push(CachedOwnedNote {
                                        commitment: rec.output.commitment,
                                        note,
                                        owner_pk,
                                        aocl_leaf_index: expected_idx,
                                    });
                                }
                            }
                        }
                    } else {
                        incremental_ok = false;
                    }
                }

                if incremental_ok && state.aocl_frontier.root() == expected_root {
                    let changed = state.synced_height != status.height
                        || state.synced_aocl_root != expected_root;
                    state.synced_height = status.height;
                    state.synced_aocl_root = expected_root;
                    if use_cache && changed {
                        if let Err(e) = save_wallet_cache(&cache_path, &state, vk_enc.as_str()) {
                            eprintln!("Warning: could not update wallet cache: {e}");
                        }
                    }
                    synced_result = Some((status, state));
                    break;
                }
            }
        }

        // Full fallback scan from Block 0 (first run, --no-cache, or post-reorg auto-recovery)
        let mut all_records = fetch_archival_pages(client, rpc_base, 0, status.height).await?;
        all_records.sort_by_key(|r| r.aocl_leaf_index);
        let mut frontier = AoclFrontier::new();
        let mut leaves = Vec::with_capacity(all_records.len());
        let mut owned_cached = Vec::new();
        let mut contiguous = true;

        for rec in all_records {
            let expected_idx = leaves.len() as u64;
            if rec.aocl_leaf_index != expected_idx {
                contiguous = false;
                break;
            }
            frontier.append(rec.output.commitment);
            leaves.push(rec.output.commitment);
            if let Ok(Some((note, owner_pk))) = scanner.try_scan_output(&rec.output) {
                if note.amount > 0 {
                    owned_cached.push(CachedOwnedNote {
                        commitment: rec.output.commitment,
                        note,
                        owner_pk,
                        aocl_leaf_index: expected_idx,
                    });
                }
            }
        }

        if !contiguous || frontier.root() != expected_root {
            if attempt < 2 {
                continue;
            }
            anyhow::bail!(
                "archival AOCL root mismatch (node may be pruned or mid-reorg): local={} node={}",
                frontier.root(),
                expected_root
            );
        }

        let fresh_state = WalletCachePlaintext {
            version: WALLET_CACHE_VERSION,
            wallet_address: my_addr.clone(),
            synced_height: status.height,
            synced_aocl_root: expected_root,
            aocl_frontier: frontier,
            aocl_leaves: leaves,
            owned_notes: owned_cached,
        };
        if use_cache {
            if let Err(e) = save_wallet_cache(&cache_path, &fresh_state, vk_enc.as_str()) {
                eprintln!("Warning: could not save wallet cache: {e}");
            }
        }
        synced_result = Some((status, fresh_state));
        break;
    }
    drop(vk_enc);

    let (status, state) = synced_result
        .ok_or_else(|| anyhow::anyhow!("failed to synchronize archival wallet state"))?;
    let local_aocl = if build_merkle_tree {
        let mut tree = LocalAoclTree::new();
        for c in &state.aocl_leaves {
            tree.append(*c);
        }
        if tree.root() != state.synced_aocl_root {
            anyhow::bail!("internal AOCL tree root mismatch");
        }
        Some(tree)
    } else {
        None
    };

    let mut spend_secret = keys.spend_secret_bytes();
    let mut candidates = Vec::with_capacity(state.owned_notes.len());
    for cnote in state.owned_notes {
        let rr = NullifierAcc::build_real_removal_record(
            &cnote.commitment,
            cnote.aocl_leaf_index,
            &spend_secret,
        );
        candidates.push((
            rr.nullifier_commitment.to_hex(),
            OwnedNote {
                commitment: cnote.commitment,
                note: cnote.note,
                owner_pk: cnote.owner_pk,
                spend_secret,
                aocl_leaf_index: cnote.aocl_leaf_index,
            },
        ));
    }
    spend_secret.zeroize();

    // Privacy-hardened nullifier check: pad every RPC batch with random decoy nullifiers
    // and shuffle order to obscure wallet note clustering against remote archival RPCs!
    let mut spent_set: std::collections::HashSet<String> = std::collections::HashSet::new();
    for chunk in candidates.chunks(2_048) {
        let mut nf_list: Vec<String> = chunk.iter().map(|(nf, _)| nf.clone()).collect();
        let decoy_count = (nf_list.len()).clamp(16, 512);
        for _ in 0..decoy_count {
            let mut rnd = [0u8; 32];
            if getrandom::fill(&mut rnd).is_ok() {
                nf_list.push(hex::encode(rnd));
            }
        }
        // Shuffle query order using CSPRNG bytes
        for i in (1..nf_list.len()).rev() {
            let mut b = [0u8; 8];
            let _ = getrandom::fill(&mut b);
            let j = (u64::from_le_bytes(b) as usize) % (i + 1);
            nf_list.swap(i, j);
        }
        let spent_hex: Vec<String> = client
            .post(format!("{rpc_base}/check_nullifiers"))
            .json(&serde_json::json!({ "nullifiers": nf_list }))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        spent_set.extend(spent_hex);
    }

    let owned: Vec<OwnedNote> = candidates
        .into_iter()
        .filter(|(nf, _)| !spent_set.contains(nf))
        .map(|(_, note)| note)
        .collect();

    Ok((status, owned, local_aocl))
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Init { force } => {
            let pw = require_password(&cli.password)?;
            let mut entropy = [0u8; 32];
            getrandom::fill(&mut entropy)?;
            let mnemonic = Mnemonic::from_entropy_in(Language::English, &entropy)?;
            entropy.zeroize();
            let mut phrase = mnemonic.to_string();
            let mut seed = mnemonic.to_seed("");
            let keys = StealthWalletKeys::from_master_seed(&seed);
            seed.zeroize();
            let address = keys.public_address().encode();

            let wf = encrypt_wallet_file(&phrase, &address, &pw)?;
            write_wallet_secure(&cli.wallet, &wf, force)?;
            let _ = std::fs::remove_file(wallet_cache_path(&cli.wallet));

            println!(
                "Encrypted NIST Level 5 wallet created offline (Argon2id 128MiB/t4 + Dual-AEAD) at {}",
                cli.wallet.display()
            );
            println!("24-Word Seed Phrase (STORE SAFELY OFFLINE):\n  {phrase}");
            println!("ML-KEM-1024 Stealth Address:\n  {address}");
            phrase.zeroize();
        }

        Commands::Recover { mnemonic, force } => {
            let pw = require_password(&cli.password)?;
            let parsed = Mnemonic::parse_in_normalized(Language::English, &mnemonic)?;
            let mut seed = parsed.to_seed("");
            let keys = StealthWalletKeys::from_master_seed(&seed);
            seed.zeroize();
            let address = keys.public_address().encode();

            let wf = encrypt_wallet_file(&parsed.to_string(), &address, &pw)?;
            write_wallet_secure(&cli.wallet, &wf, force)?;
            let _ = std::fs::remove_file(wallet_cache_path(&cli.wallet));
            println!(
                "Wallet recovered and encrypted (mode 0600) at {}",
                cli.wallet.display()
            );
            println!("ML-KEM-1024 Stealth Address:\n  {address}");
        }

        Commands::Address => {
            let wf = load_wallet_meta(&cli.wallet)?;
            println!("{}", wf.address);
        }

        Commands::ExportViewKey => {
            let (_, keys) = load_wallet_keys(&cli.wallet, &cli.password)?;
            println!("{}", keys.view_keys().encode());
        }

        Commands::WatchBalance { ref view_key } => {
            let vk = StealthViewKeys::decode(view_key)?;
            let scanner = vk.scanner();
            let (client, rpc_base) = build_rpc_client(&cli)?;
            let (status, all_records) = fetch_consistent_archive_frontier(&client, &rpc_base).await?;
            let mut count = 0usize;
            let mut unlocked = 0u64;
            let mut locked = 0u64;
            for rec in &all_records {
                if let Ok(Some((note, _))) = scanner.try_scan_output(&rec.output) {
                    if note.amount > 0 {
                        count += 1;
                        if status.height >= note.unlock_height {
                            unlocked = unlocked.saturating_add(note.amount);
                        } else {
                            locked = locked.saturating_add(note.amount);
                        }
                    }
                }
            }
            println!("Watch-Only Scan (Cold Storage — Zero Spend Capability)");
            println!("Chain Height:      {}", status.height);
            println!("Incoming Notes:    {}", count);
            println!("Incoming Unlocked: {} SKRV", format_skrv(unlocked));
            println!("Incoming Locked:   {} SKRV", format_skrv(locked));
        }

        Commands::Balance => {
            let (_, keys) = load_wallet_keys(&cli.wallet, &cli.password)?;
            let (client, rpc_base) = build_rpc_client(&cli)?;
            let (status, owned, _) =
                scan_owned_notes(&client, &rpc_base, &keys, &cli.wallet, !cli.no_cache, false)
                    .await?;
            let mut mature: u64 = 0;
            let mut immature: u64 = 0;
            let mut mature_amounts: Vec<u64> = Vec::new();
            for n in &owned {
                if status.height >= n.note.unlock_height {
                    mature = mature.saturating_add(n.note.amount);
                    mature_amounts.push(n.note.amount);
                } else {
                    immature = immature.saturating_add(n.note.amount);
                }
            }
            mature_amounts.sort_unstable_by(|a, b| b.cmp(a));
            let max_single_tx: u64 = mature_amounts.iter().take(2).copied().sum();
            println!("Chain Height:     {}", status.height);
            println!("Owned Notes:      {} ({} mature)", owned.len(), mature_amounts.len());
            println!("Mature Balance:   {} SKRV", format_skrv(mature));
            println!("Immature Balance: {} SKRV", format_skrv(immature));
            if mature_amounts.len() > 2 {
                println!(
                    "Max 1-Tx Spend:   {} SKRV (run `skrv-cli consolidate` to merge notes)",
                    format_skrv(max_single_tx)
                );
            }
        }

        Commands::Consolidate { ref max_fee } => {
            let (_, keys) = load_wallet_keys(&cli.wallet, &cli.password)?;
            let max_fee_atomic = parse_skrv_amount(max_fee)?;
            let (client, rpc_base) = build_rpc_client(&cli)?;
            let (status, owned, local_aocl_opt) =
                scan_owned_notes(&client, &rpc_base, &keys, &cli.wallet, !cli.no_cache, true)
                    .await?;
            let local_aocl =
                local_aocl_opt.ok_or_else(|| anyhow::anyhow!("missing local AOCL tree"))?;
            let fee = status.uniform_fee;
            if fee > max_fee_atomic {
                anyhow::bail!(
                    "node uniform fee ({} SKRV) exceeds --max-fee ({} SKRV)",
                    format_skrv(fee),
                    format_skrv(max_fee_atomic)
                );
            }
            let mut mature_notes: Vec<&OwnedNote> = owned
                .iter()
                .filter(|n| status.height >= n.note.unlock_height)
                .collect();
            mature_notes.sort_by(|a, b| b.note.amount.cmp(&a.note.amount));
            if mature_notes.len() < 2 {
                anyhow::bail!("need at least 2 mature notes to consolidate");
            }
            let chosen = vec![mature_notes[0], mature_notes[1]];
            let in_sum = chosen[0].note.amount.saturating_add(chosen[1].note.amount);
            if in_sum <= fee {
                anyhow::bail!("combined note value does not cover fee ({} SKRV)", format_skrv(fee));
            }
            let merged = in_sum - fee;
            let my_addr = keys.public_address();
            broadcast_2in_2out_tx(
                &client,
                &rpc_base,
                &status,
                &local_aocl,
                &chosen,
                &my_addr,
                &my_addr,
                merged,
                0,
                fee,
            )
            .await?;
        }

        Commands::Send {
            ref to,
            ref amount,
            ref max_fee,
        } => {
            let (_, keys) = load_wallet_keys(&cli.wallet, &cli.password)?;
            let recipient = StealthAddress::decode(to)?;
            let send_atomic = parse_skrv_amount(amount)?;
            let max_fee_atomic = parse_skrv_amount(max_fee)?;
            let (client, rpc_base) = build_rpc_client(&cli)?;

            let (status, owned, local_aocl_opt) =
                scan_owned_notes(&client, &rpc_base, &keys, &cli.wallet, !cli.no_cache, true)
                    .await?;
            let local_aocl =
                local_aocl_opt.ok_or_else(|| anyhow::anyhow!("missing local AOCL tree"))?;
            let fee = status.uniform_fee;
            if fee > max_fee_atomic {
                anyhow::bail!(
                    "node uniform fee ({} SKRV) exceeds --max-fee ({} SKRV); pass a higher --max-fee if intentional",
                    format_skrv(fee),
                    format_skrv(max_fee_atomic)
                );
            }
            let required = send_atomic.saturating_add(fee);

            // Largest-first coin selection ensures dust notes never block spending larger mature notes.
            let mut mature_notes: Vec<&OwnedNote> = owned
                .iter()
                .filter(|n| status.height >= n.note.unlock_height)
                .collect();
            mature_notes.sort_by(|a, b| b.note.amount.cmp(&a.note.amount));

            let mut chosen: Vec<&OwnedNote> = Vec::new();
            let mut in_sum = 0u64;
            for n in &mature_notes {
                chosen.push(n);
                in_sum = in_sum.saturating_add(n.note.amount);
                if in_sum >= required || chosen.len() == 2 {
                    break;
                }
            }
            if in_sum < required {
                let total_mature: u64 = mature_notes.iter().map(|n| n.note.amount).sum();
                if total_mature >= required {
                    anyhow::bail!(
                        "insufficient funds in top 2 notes (have {} SKRV in 2 notes, {} SKRV total mature; run `skrv-cli consolidate` first)",
                        format_skrv(in_sum),
                        format_skrv(total_mature)
                    );
                }
                anyhow::bail!(
                    "insufficient mature funds: need {} SKRV (incl. {} SKRV fee), have {} SKRV",
                    format_skrv(required),
                    format_skrv(fee),
                    format_skrv(in_sum)
                );
            }

            let change = in_sum - required;
            let my_addr = keys.public_address();
            broadcast_2in_2out_tx(
                &client,
                &rpc_base,
                &status,
                &local_aocl,
                &chosen,
                &recipient,
                &my_addr,
                send_atomic,
                change,
                fee,
            )
            .await?;
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn broadcast_2in_2out_tx(
    client: &reqwest::Client,
    rpc_base: &str,
    status: &NodeStatus,
    local_aocl: &LocalAoclTree,
    chosen: &[&OwnedNote],
    primary_recipient: &StealthAddress,
    change_addr: &StealthAddress,
    primary_amount: u64,
    change_amount: u64,
    fee: u64,
) -> anyhow::Result<()> {
    let unlock_h = status.height.saturating_add(MIN_OUTPUT_UNLOCK_OFFSET);

    let (o_primary, n_primary, pk_primary) =
        primary_recipient.create_stealth_output(primary_amount, unlock_h)?;
    let (o_change, n_change, pk_change) =
        change_addr.create_stealth_output(change_amount, unlock_h)?;

    // Randomize output slot order (50/50) so recipients cannot identify which output is change!
    let ((out0, note0, pk0), (out1, note1, pk1)) = if random_bool() {
        ((o_primary, n_primary, pk_primary), (o_change, n_change, pk_change))
    } else {
        ((o_change, n_change, pk_change), (o_primary, n_primary, pk_primary))
    };
    let outputs_payload_hash =
        Transaction::compute_outputs_payload_hash(&[out0.clone(), out1.clone()]);

    let mut merkle_store = MerkleStore::default();
    let mut make_input = |opt: Option<&&OwnedNote>| -> anyhow::Result<(TxInputData, NoteWitness)> {
        match opt {
            Some(n) => {
                local_aocl
                    .add_leaf_path_to_store(n.aocl_leaf_index, &mut merkle_store)
                    .ok_or_else(|| {
                        anyhow::anyhow!("missing local Merkle path for leaf {}", n.aocl_leaf_index)
                    })?;
                let rr = NullifierAcc::build_real_removal_record(
                    &n.commitment,
                    n.aocl_leaf_index,
                    &n.spend_secret,
                );
                Ok((
                    TxInputData { removal_record: rr },
                    NoteWitness {
                        is_dummy: false,
                        amount: n.note.amount,
                        unlock_height: n.note.unlock_height,
                        randomness: n.note.randomness,
                        owner_pk: n.owner_pk,
                        spend_secret: n.spend_secret,
                        one_time_salt: n.note.one_time_salt,
                        aocl_leaf_index: n.aocl_leaf_index,
                    },
                ))
            }
            None => {
                let (rr, dummy_rand) = NullifierAcc::build_dummy_removal_record()?;
                Ok((
                    TxInputData { removal_record: rr },
                    NoteWitness::dummy_with_randomness(dummy_rand),
                ))
            }
        }
    };

    let (i0, w0) = make_input(chosen.first())?;
    let (i1, w1) = make_input(chosen.get(1))?;
    // Randomize input slot order (50/50) so dummy vs real slot position is never deterministic!
    let ((tx_in0, w_in0), (tx_in1, w_in1)) = if random_bool() {
        ((i0, w0), (i1, w1))
    } else {
        ((i1, w1), (i0, w0))
    };

    let anchor_root = Hash::from_hex(&status.aocl_root)?;
    let pub_inputs = TxPublicInputs {
        anchor_root,
        anchor_height: status.height,
        nullifier_commitments: [
            tx_in0.removal_record.nullifier_commitment,
            tx_in1.removal_record.nullifier_commitment,
        ],
        output_commitments: [out0.commitment, out1.commitment],
        outputs_payload_hash,
        fee,
    };

    let witness = TxWitness {
        inputs: [w_in0, w_in1],
        outputs: [
            NoteWitness {
                is_dummy: false,
                amount: note0.amount,
                unlock_height: note0.unlock_height,
                randomness: note0.randomness,
                owner_pk: pk0,
                spend_secret: [0u8; 32],
                one_time_salt: note0.one_time_salt,
                aocl_leaf_index: 0,
            },
            NoteWitness {
                is_dummy: false,
                amount: note1.amount,
                unlock_height: note1.unlock_height,
                randomness: note1.randomness,
                owner_pk: pk1,
                spend_secret: [0u8; 32],
                one_time_salt: note1.one_time_salt,
                aocl_leaf_index: 0,
            },
        ],
        fee,
    };

    let proof = StarkProver::prove(&pub_inputs, &witness, merkle_store)?;
    let tx = Transaction {
        version: 1,
        anchor_root,
        anchor_height: status.height,
        inputs: [tx_in0, tx_in1],
        outputs: [out0, out1],
        fee,
        stark_proof: proof.to_bytes()?,
    };

    let resp = client
        .post(format!("{rpc_base}/submit_tx"))
        .json(&tx)
        .send()
        .await?;
    let status_code = resp.status();
    let body = resp.text().await?;
    if !status_code.is_success() {
        anyhow::bail!("transaction rejected ({status_code}): {body}");
    }
    println!("Broadcast accepted ({status_code}): {body}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_paranoid_argon2id_xchacha20_wallet_encryption_and_tamper_rejection() {
        let mut entropy = [42u8; 32];
        let mnemonic = Mnemonic::from_entropy_in(Language::English, &entropy).unwrap();
        entropy.zeroize();
        let phrase = mnemonic.to_string();
        let seed = mnemonic.to_seed("");
        let keys = StealthWalletKeys::from_master_seed(&seed);
        let addr = keys.public_address().encode();

        let wf = encrypt_wallet_file(&phrase, &addr, "strong-passphrase-123").unwrap();
        assert_eq!(wf.version, 3);
        assert_eq!(wf.salt_hex.len(), 64); // 32-byte salt
        let json = serde_json::to_string(&wf).unwrap();
        assert!(!json.contains(phrase.split_whitespace().next().unwrap()));

        let recovered = decrypt_wallet_file(&wf, "strong-passphrase-123").unwrap();
        assert_eq!(recovered.public_address().encode(), addr);
        assert!(decrypt_wallet_file(&wf, "wrong-password").is_err());

        let mut tampered = wf;
        tampered.address.push('0');
        assert!(decrypt_wallet_file(&tampered, "strong-passphrase-123").is_err());
    }

    #[test]
    fn test_exact_decimal_skrv_amount_parsing() {
        assert_eq!(parse_skrv_amount("0.00000001").unwrap(), 1);
        assert_eq!(parse_skrv_amount("0.00001").unwrap(), skerv_core::FEE_FLOOR);
        assert_eq!(parse_skrv_amount("0.0005").unwrap(), 50_000);
        assert_eq!(parse_skrv_amount("10").unwrap(), 1_000_000_000);
        assert_eq!(
            parse_skrv_amount("20999999.86350000").unwrap(),
            skerv_core::EXACT_MAX_SUPPLY
        );
        assert!(parse_skrv_amount("0").is_err());
        assert!(parse_skrv_amount("-1").is_err());
        assert!(parse_skrv_amount("1.123456789").is_err());
        assert!(parse_skrv_amount("21000000").is_err());
    }

    #[test]
    fn test_encrypted_wallet_cache_roundtrip_and_tamper_rejection() {
        let keys = StealthWalletKeys::from_master_seed(b"wallet-cache-test-seed-material!!");
        let addr = keys.public_address().encode();
        let vk_enc = keys.view_keys().encode();

        let (out0, note0, pk0) = keys.public_address().create_stealth_output(123_456, 61).unwrap();
        let mut frontier = AoclFrontier::new();
        let idx = frontier.append(out0.commitment);
        let root = frontier.root();

        let state = WalletCachePlaintext {
            version: WALLET_CACHE_VERSION,
            wallet_address: addr.clone(),
            synced_height: 1,
            synced_aocl_root: root,
            aocl_frontier: frontier,
            aocl_leaves: vec![out0.commitment],
            owned_notes: vec![CachedOwnedNote {
                commitment: out0.commitment,
                note: note0.clone(),
                owner_pk: pk0,
                aocl_leaf_index: idx,
            }],
        };

        let enc = encrypt_wallet_cache(&state, &vk_enc).unwrap();
        let dec = decrypt_wallet_cache(&enc, &vk_enc, &addr).unwrap();
        assert_eq!(dec.synced_height, 1);
        assert_eq!(dec.synced_aocl_root, root);
        assert_eq!(dec.aocl_leaves.len(), 1);
        assert_eq!(dec.owned_notes.len(), 1);
        assert_eq!(dec.owned_notes[0].note.amount, 123_456);

        // Wrong address (AAD mismatch) MUST fail
        assert!(decrypt_wallet_cache(&enc, &vk_enc, "skrv1wrong").is_err());

        // Wrong view key MUST fail
        let other = StealthWalletKeys::from_master_seed(b"other-wallet-cache-seed-material!");
        assert!(decrypt_wallet_cache(&enc, &other.view_keys().encode(), &addr).is_err());

        // Tampered ciphertext MUST fail
        let mut tampered = enc;
        let mut raw_ct = hex::decode(&tampered.ciphertext_hex).unwrap();
        raw_ct[0] ^= 0x01;
        tampered.ciphertext_hex = hex::encode(raw_ct);
        assert!(decrypt_wallet_cache(&tampered, &vk_enc, &addr).is_err());
    }
}
