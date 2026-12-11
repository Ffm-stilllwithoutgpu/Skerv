//! `skrv-cli` — Skerv (SKRV) wallet CLI.

use aes_gcm_siv::{
    aead::{Aead, KeyInit, Payload},
    Aes256GcmSiv, Nonce as AesNonce,
};
use argon2::{Algorithm, Argon2, Params, Version};
use bip39::{Language, Mnemonic};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use clap::{Parser, Subcommand};
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_512};
use skerv_core::{
    default_data_dir, Transaction, TxInputData, ZkDigest, ATOMIC_UNITS_PER_SKRV,
    MIN_OUTPUT_UNLOCK_OFFSET,
};
use skerv_crypto::{
    bytes40_to_canonical_zk, AoclAuthPath, AoclFrontier, LocalAoclTree, NotePlaintext, NoteWitness,
    NullifierAcc, StarkProver, StealthAddress, StealthViewKeys, StealthWalletKeys, TxPublicInputs,
    TxWitness,
};
use skerv_storage::ArchivedStealthRecord;
use std::collections::{BTreeMap, HashSet};
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Argon2id KDF parameters: 128 MiB RAM, 4 iterations, 1 lane, 64-byte output.
const ARGON2_M_COST_KIB: u32 = 131_072;
const ARGON2_T_COST: u32 = 4;
const ARGON2_P_COST: u32 = 1;
const WALLET_FILE_VERSION: u16 = 3;
const WALLET_CACHE_VERSION: u16 = 3;
const WALLET_CONTACTS_VERSION: u16 = 1;
const ARCHIVAL_SCAN_PAGE_SIZE: u64 = 200;

#[derive(Parser, Debug)]
#[command(name = "skrv-cli", version, about = "Skerv (SKRV) wallet CLI")]
struct Cli {
    /// Path to encrypted wallet file.
    #[arg(long, default_value = "wallet.dat")]
    wallet: PathBuf,

    /// Wallet password (omit to enter interactively without echo).
    #[arg(long, env = "SKERV_WALLET_PASSWORD", hide_env_values = true)]
    password: Option<String>,

    /// Local skrvd RPC URL (ignored when --rpc-unix is set).
    #[arg(long, default_value = "http://127.0.0.1:19472")]
    rpc: String,

    /// Unix socket path for local RPC.
    #[arg(long)]
    rpc_unix: Option<PathBuf>,

    /// Path to skrvd's .rpc_cookie file (default: <data-dir>/.rpc_cookie).
    #[arg(long)]
    rpc_cookie: Option<PathBuf>,

    /// Explicit RPC bearer token (overrides --rpc-cookie).
    #[arg(long, env = "SKERV_RPC_TOKEN", hide_env_values = true)]
    rpc_token: Option<String>,

    /// Disable local scan cache (<wallet>.cache) and rescan from block 0.
    #[arg(long, default_value_t = false)]
    no_cache: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Create a new encrypted wallet offline and display its 24-word seed phrase.
    Init {
        /// Overwrite an existing wallet file.
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    /// Recover a wallet from a 24-word BIP-39 seed phrase.
    Recover {
        /// 24-word seed phrase (omit to enter interactively without echo).
        #[arg(long)]
        mnemonic: Option<String>,
        /// Overwrite an existing wallet file.
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    /// Print the wallet's receiving address or visual fingerprint (no password required).
    Address {
        /// Print only the 16-character verification fingerprint (XXXX-XXXX-XXXX-XXXX).
        #[arg(long, default_value_t = false)]
        fingerprint: bool,
    },
    /// Manage the local encrypted address book (<wallet>.contacts).
    Contacts {
        #[command(subcommand)]
        action: ContactAction,
    },
    /// Export the wallet's watch-only key (skrvview1..., no spend capability).
    ExportViewKey,
    /// Scan an archival node using a watch-only key.
    WatchBalance {
        /// Watch-only key (skrvview1...; omit to enter interactively without echo).
        #[arg(long)]
        view_key: Option<String>,
    },
    /// Sync with an archival node and print spendable and locked balances.
    Balance,
    /// List received notes with block heights, amounts, and spend status.
    History,
    /// Create and broadcast a 2-in / 2-out transaction.
    Send {
        /// Recipient address (skrv1...) or saved contact alias.
        #[arg(long)]
        to: String,
        /// Amount in SKRV (up to 8 decimal places, e.g. "1.5" or "0.00001").
        #[arg(long)]
        amount: String,
        /// Maximum fee willing to pay in SKRV.
        #[arg(long, default_value = "0.01")]
        max_fee: String,
        /// Skip interactive confirmation prompt.
        #[arg(short = 'y', long, default_value_t = false)]
        yes: bool,
    },
    /// Merge the 2 largest mature notes into 1 note back to this wallet.
    Consolidate {
        /// Maximum fee willing to pay in SKRV.
        #[arg(long, default_value = "0.01")]
        max_fee: String,
        /// Skip interactive confirmation prompt.
        #[arg(short = 'y', long, default_value_t = false)]
        yes: bool,
    },
}

#[derive(Subcommand, Debug)]
enum ContactAction {
    /// Save a recipient skrv1... address under a local alias.
    Add {
        /// Local alias (alphanumeric, '-', '_', '.'; must not start with skrv1).
        name: String,
        /// Recipient skrv1... address.
        address: String,
        /// Overwrite an existing contact with the same name.
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    /// List saved contacts with their verification fingerprints.
    List,
    /// Show the full address and fingerprint for a saved contact.
    Show {
        /// Contact alias.
        name: String,
        /// Print only the raw skrv1... address.
        #[arg(long, default_value_t = false)]
        address_only: bool,
    },
    /// Remove a contact from the encrypted address book.
    Remove {
        /// Contact alias.
        name: String,
    },
}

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

/// Cached owned note metadata (never stores spend_secret).
#[derive(Clone, Serialize, Deserialize)]
struct CachedOwnedNote {
    block_height: u64,
    commitment: ZkDigest,
    note: NotePlaintext,
    owner_pk: ZkDigest,
    aocl_leaf_index: u64,
}

/// Plaintext payload for the encrypted incremental scan cache (<wallet>.cache).
#[derive(Serialize, Deserialize)]
struct WalletCachePlaintext {
    version: u16,
    wallet_address: String,
    synced_height: u64,
    synced_aocl_root: ZkDigest,
    aocl_frontier: AoclFrontier,
    aocl_leaves: Vec<ZkDigest>,
    owned_notes: Vec<CachedOwnedNote>,
}

/// Encrypted on-disk incremental scan cache.
#[derive(Serialize, Deserialize)]
struct EncryptedWalletCacheFile {
    version: u16,
    nonce_hex: String,
    ciphertext_hex: String,
}

/// Plaintext payload for the encrypted local address book (<wallet>.contacts).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct WalletContactsPlaintext {
    version: u16,
    wallet_address: String,
    entries: BTreeMap<String, String>,
}

/// Encrypted on-disk local address book.
#[derive(Serialize, Deserialize)]
struct EncryptedWalletContactsFile {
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
    block_height: u64,
    #[zeroize(skip)]
    note: NotePlaintext,
    #[zeroize(skip)]
    owner_pk: ZkDigest,
    spend_secret: ZkDigest,
    aocl_leaf_index: u64,
    #[zeroize(skip)]
    commitment: ZkDigest,
}

/// Exact integer SKRV formatting (8 decimal places).
fn format_skrv(atomic: u64) -> String {
    let whole = atomic / ATOMIC_UNITS_PER_SKRV;
    let frac = atomic % ATOMIC_UNITS_PER_SKRV;
    format!("{whole}.{frac:08}")
}

fn short_addr(addr: &str) -> String {
    if addr.len() > 40 {
        format!("{}...{}", &addr[..24], &addr[addr.len() - 12..])
    } else {
        addr.to_string()
    }
}

fn print_mnemonic_grid(phrase: &str) {
    let words: Vec<&str> = phrase.split_whitespace().collect();
    for (row_idx, row) in words.chunks(4).enumerate() {
        let mut line = String::new();
        for (col_idx, word) in row.iter().enumerate() {
            let num = row_idx * 4 + col_idx + 1;
            line.push_str(&format!("{num:>2}. {word:<14}"));
        }
        println!("  {}", line.trim_end());
    }
}

fn random_bool() -> anyhow::Result<bool> {
    let mut b = [0u8; 1];
    getrandom::fill(&mut b).map_err(|e| anyhow::anyhow!("OS CSPRNG failed: {e}"))?;
    Ok((b[0] & 1) == 1)
}

#[cfg(unix)]
fn read_hidden_line(prompt: &str) -> anyhow::Result<Zeroizing<String>> {
    let stdin = io::stdin();
    if !stdin.is_terminal() {
        let mut line = String::new();
        stdin.lock().read_line(&mut line)?;
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]).to_string();
        line.zeroize();
        return Ok(Zeroizing::new(trimmed));
    }

    let mut stderr = io::stderr();
    write!(stderr, "{prompt}")?;
    stderr.flush()?;

    struct TermiosGuard {
        orig: libc::termios,
    }
    impl Drop for TermiosGuard {
        fn drop(&mut self) {
            // SAFETY: restores the previously queried terminal attributes on STDIN_FILENO.
            unsafe {
                libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &self.orig);
            }
        }
    }

    let mut orig: libc::termios = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(libc::STDIN_FILENO, &mut orig) } != 0 {
        anyhow::bail!("failed to read terminal attributes for hidden input");
    }
    let guard = TermiosGuard { orig };
    let mut no_echo = orig;
    no_echo.c_lflag &= !libc::ECHO;
    if unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &no_echo) } != 0 {
        anyhow::bail!("failed to disable terminal echo");
    }

    let mut line = String::new();
    let read_res = stdin.lock().read_line(&mut line);
    drop(guard);
    writeln!(stderr)?;
    read_res?;
    let trimmed = line.trim_end_matches(&['\r', '\n'][..]).to_string();
    line.zeroize();
    Ok(Zeroizing::new(trimmed))
}

#[cfg(windows)]
fn read_hidden_line(prompt: &str) -> anyhow::Result<Zeroizing<String>> {
    let stdin = io::stdin();
    if !stdin.is_terminal() {
        let mut line = String::new();
        stdin.lock().read_line(&mut line)?;
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]).to_string();
        line.zeroize();
        return Ok(Zeroizing::new(trimmed));
    }

    const STD_INPUT_HANDLE: u32 = (-10i32) as u32;
    const ENABLE_ECHO_INPUT: u32 = 0x0004;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetStdHandle(n_std_handle: u32) -> isize;
        fn GetConsoleMode(h_console_handle: isize, lp_mode: *mut u32) -> i32;
        fn SetConsoleMode(h_console_handle: isize, dw_mode: u32) -> i32;
    }

    let mut stderr = io::stderr();
    write!(stderr, "{prompt}")?;
    stderr.flush()?;

    let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    if handle == 0 || handle == -1 {
        anyhow::bail!("failed to open Windows console input handle");
    }
    let mut orig_mode: u32 = 0;
    if unsafe { GetConsoleMode(handle, &mut orig_mode) } == 0 {
        anyhow::bail!("failed to read Windows console mode");
    }
    struct ConsoleGuard {
        handle: isize,
        orig_mode: u32,
    }
    impl Drop for ConsoleGuard {
        fn drop(&mut self) {
            unsafe {
                SetConsoleMode(self.handle, self.orig_mode);
            }
        }
    }
    let guard = ConsoleGuard { handle, orig_mode };
    if unsafe { SetConsoleMode(handle, orig_mode & !ENABLE_ECHO_INPUT) } == 0 {
        anyhow::bail!("failed to disable Windows console echo");
    }

    let mut line = String::new();
    let read_res = stdin.lock().read_line(&mut line);
    drop(guard);
    writeln!(stderr)?;
    read_res?;
    let trimmed = line.trim_end_matches(&['\r', '\n'][..]).to_string();
    line.zeroize();
    Ok(Zeroizing::new(trimmed))
}

#[cfg(not(any(unix, windows)))]
fn read_hidden_line(prompt: &str) -> anyhow::Result<Zeroizing<String>> {
    let mut stderr = io::stderr();
    write!(stderr, "{prompt}")?;
    stderr.flush()?;
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    let trimmed = line.trim_end_matches(&['\r', '\n'][..]).to_string();
    line.zeroize();
    Ok(Zeroizing::new(trimmed))
}

fn resolve_password(
    opt: &Option<String>,
    confirm_new: bool,
) -> anyhow::Result<Zeroizing<String>> {
    if let Some(pw) = opt {
        if pw.is_empty() {
            anyhow::bail!("wallet password cannot be empty");
        }
        if std::env::var_os("SKERV_WALLET_PASSWORD").is_none() {
            eprintln!(
                "Warning: passing --password on the command line may expose it in shell history or process lists."
            );
        }
        return Ok(Zeroizing::new(pw.clone()));
    }

    let pw = read_hidden_line("Wallet password: ")?;
    if pw.is_empty() {
        anyhow::bail!("wallet password cannot be empty");
    }
    if confirm_new && io::stdin().is_terminal() {
        let confirm = read_hidden_line("Confirm wallet password: ")?;
        if pw.as_str() != confirm.as_str() {
            anyhow::bail!("passwords do not match");
        }
    }
    Ok(pw)
}

fn confirm_action(summary: &str, auto_yes: bool) -> anyhow::Result<bool> {
    println!("{summary}");
    if auto_yes {
        return Ok(true);
    }
    let mut stderr = io::stderr();
    write!(stderr, "Proceed? [y/N]: ")?;
    stderr.flush()?;
    let mut answer = String::new();
    io::stdin().lock().read_line(&mut answer)?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

fn wallet_argon2() -> anyhow::Result<Argon2<'static>> {
    let params = Params::new(ARGON2_M_COST_KIB, ARGON2_T_COST, ARGON2_P_COST, Some(64))
        .map_err(|e| anyhow::anyhow!("Argon2id params error: {e}"))?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

fn expand_wallet_keys(master64: &[u8; 64], nonce24: &[u8; 24]) -> ([u8; 32], [u8; 12], [u8; 32]) {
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

    let mut master = Zeroizing::new([0u8; 64]);
    wallet_argon2()?
        .hash_password_into(password.as_bytes(), &salt, master.as_mut())
        .map_err(|e| anyhow::anyhow!("Argon2id KDF failed: {e}"))?;

    let (k_aes_raw, aes_nonce, k_chacha_raw) = expand_wallet_keys(&master, &nonce);
    let k_aes = Zeroizing::new(k_aes_raw);
    let k_chacha = Zeroizing::new(k_chacha_raw);

    let aes = Aes256GcmSiv::new_from_slice(k_aes.as_slice())
        .map_err(|_| anyhow::anyhow!("AES-256-GCM-SIV init failed"))?;
    let inner = Zeroizing::new(
        aes.encrypt(
            &AesNonce::from(aes_nonce),
            Payload {
                msg: mnemonic.as_bytes(),
                aad: address.as_bytes(),
            },
        )
        .map_err(|_| anyhow::anyhow!("wallet inner encryption failed"))?,
    );

    let chacha = XChaCha20Poly1305::new_from_slice(k_chacha.as_slice())
        .map_err(|_| anyhow::anyhow!("XChaCha20-Poly1305 init failed"))?;
    let ciphertext = chacha
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: inner.as_slice(),
                aad: address.as_bytes(),
            },
        )
        .map_err(|_| anyhow::anyhow!("wallet outer encryption failed"))?;

    Ok(EncryptedWalletFile {
        version: WALLET_FILE_VERSION,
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
) -> anyhow::Result<(StealthWalletKeys, Zeroizing<[u8; 64]>)> {
    if wf.version != WALLET_FILE_VERSION {
        anyhow::bail!(
            "unsupported wallet format version {} (expected {})",
            wf.version,
            WALLET_FILE_VERSION
        );
    }
    let salt = hex::decode(&wf.salt_hex)?;
    let nonce_bytes = hex::decode(&wf.nonce_hex)?;
    let ciphertext = hex::decode(&wf.ciphertext_hex)?;
    if nonce_bytes.len() != 24 {
        anyhow::bail!("invalid wallet nonce length");
    }
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&nonce_bytes);

    let mut master = Zeroizing::new([0u8; 64]);
    wallet_argon2()?
        .hash_password_into(password.as_bytes(), &salt, master.as_mut())
        .map_err(|e| anyhow::anyhow!("Argon2id KDF failed: {e}"))?;
    let (k_aes_raw, aes_nonce, k_chacha_raw) = expand_wallet_keys(&master, &nonce);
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
                    aad: wf.address.as_bytes(),
                },
            )
            .map_err(|_| anyhow::anyhow!("incorrect wallet password or corrupted wallet file"))?,
    );

    let aes = Aes256GcmSiv::new_from_slice(k_aes.as_slice())
        .map_err(|_| anyhow::anyhow!("AES-256-GCM-SIV init failed"))?;
    let pt = Zeroizing::new(
        aes.decrypt(
            &AesNonce::from(aes_nonce),
            Payload {
                msg: inner.as_slice(),
                aad: wf.address.as_bytes(),
            },
        )
        .map_err(|_| anyhow::anyhow!("incorrect wallet password or corrupted wallet file"))?,
    );

    let phrase = Zeroizing::new(String::from_utf8(pt.as_slice().to_vec())?);
    let mnemonic = Mnemonic::parse_in_normalized(Language::English, phrase.as_str())?;
    let mut seed = mnemonic.to_seed("");
    let keys = StealthWalletKeys::from_master_seed(&seed);
    seed.zeroize();
    Ok((keys, master))
}

fn load_wallet_meta(path: &Path) -> anyhow::Result<EncryptedWalletFile> {
    let text = std::fs::read_to_string(path).map_err(|e| {
        anyhow::anyhow!(
            "failed to read wallet file at {}: {e}",
            path.display()
        )
    })?;
    serde_json::from_str(&text)
        .map_err(|e| anyhow::anyhow!("invalid wallet file at {}: {e}", path.display()))
}

fn load_wallet_keys(
    path: &Path,
    password: &Option<String>,
) -> anyhow::Result<(EncryptedWalletFile, StealthWalletKeys, Zeroizing<[u8; 64]>)> {
    let wf = load_wallet_meta(path)?;
    let pw = resolve_password(password, false)?;
    let (keys, master) = decrypt_wallet_file(&wf, pw.as_str())?;
    Ok((wf, keys, master))
}

fn build_rpc_client(cli: &Cli) -> anyhow::Result<(reqwest::Client, String)> {
    let token = if let Some(ref t) = cli.rpc_token {
        t.trim().to_string()
    } else {
        let cookie_path = cli
            .rpc_cookie
            .clone()
            .unwrap_or_else(|| default_data_dir().join(".rpc_cookie"));
        std::fs::read_to_string(&cookie_path)
            .map_err(|e| {
                anyhow::anyhow!(
                    "failed to read RPC cookie at {} ({e}); start skrvd or pass --rpc-cookie / --rpc-token",
                    cookie_path.display()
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

    #[allow(unused_mut)]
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

/// Exact decimal parser for SKRV amounts (up to 8 decimal places).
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

/// Atomically write a sensitive file with mode `0600` on Unix and `sync_all` on all platforms.
fn write_file_atomic_secure(path: &Path, data: &[u8]) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let mut tmp_os = path.as_os_str().to_os_string();
    tmp_os.push(".tmp");
    let tmp_path = PathBuf::from(tmp_os);
    #[cfg(unix)]
    {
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
        let mut f = std::fs::File::create(&tmp_path)?;
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp_path, path)?;
    }
    Ok(())
}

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

fn wallet_contacts_path(wallet_path: &Path) -> PathBuf {
    let mut os = wallet_path.as_os_str().to_os_string();
    os.push(".contacts");
    PathBuf::from(os)
}

fn validate_contact_name(name: &str) -> anyhow::Result<()> {
    if name.is_empty() || name.len() > 64 {
        anyhow::bail!("contact alias must be 1 to 64 characters");
    }
    if name.to_ascii_lowercase().starts_with("skrv1") {
        anyhow::bail!("contact alias must not start with 'skrv1'");
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        anyhow::bail!("contact alias may only contain ASCII letters, digits, '-', '_', and '.'");
    }
    Ok(())
}

/// Derive address-book encryption keys from BOTH the unlocked wallet password master key AND view key.
fn expand_contacts_keys(
    wallet_master: &[u8; 64],
    view_key_encoded: &str,
    nonce24: &[u8; 24],
) -> ([u8; 32], [u8; 12], [u8; 32]) {
    let mut s3 = Sha3_512::new();
    s3.update(b"SKERV_WALLET_CONTACTS_V1_AES256_SHA3");
    s3.update(wallet_master);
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
    b3.update(b"SKERV_WALLET_CONTACTS_V1_XCHACHA20_B3");
    b3.update(wallet_master);
    b3.update(view_key_encoded.as_bytes());
    let k_chacha = *b3.finalize().as_bytes();
    (k_aes, aes_nonce, k_chacha)
}

fn encrypt_wallet_contacts(
    contacts: &WalletContactsPlaintext,
    wallet_master: &[u8; 64],
    view_key_encoded: &str,
) -> anyhow::Result<EncryptedWalletContactsFile> {
    let mut nonce = [0u8; 24];
    getrandom::fill(&mut nonce)?;
    let (k_aes_raw, aes_nonce, k_chacha_raw) =
        expand_contacts_keys(wallet_master, view_key_encoded, &nonce);
    let k_aes = Zeroizing::new(k_aes_raw);
    let k_chacha = Zeroizing::new(k_chacha_raw);

    let raw = Zeroizing::new(
        bincode::serde::encode_to_vec(contacts, bincode::config::standard())
            .map_err(|e| anyhow::anyhow!("contacts encode failed: {e}"))?,
    );

    let aes = Aes256GcmSiv::new_from_slice(k_aes.as_slice())
        .map_err(|_| anyhow::anyhow!("AES-256-GCM-SIV init failed"))?;
    let inner = Zeroizing::new(
        aes.encrypt(
            &AesNonce::from(aes_nonce),
            Payload {
                msg: raw.as_slice(),
                aad: contacts.wallet_address.as_bytes(),
            },
        )
        .map_err(|_| anyhow::anyhow!("wallet contacts inner encryption failed"))?,
    );

    let chacha = XChaCha20Poly1305::new_from_slice(k_chacha.as_slice())
        .map_err(|_| anyhow::anyhow!("XChaCha20-Poly1305 init failed"))?;
    let ciphertext = chacha
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: inner.as_slice(),
                aad: contacts.wallet_address.as_bytes(),
            },
        )
        .map_err(|_| anyhow::anyhow!("wallet contacts outer encryption failed"))?;

    Ok(EncryptedWalletContactsFile {
        version: WALLET_CONTACTS_VERSION,
        nonce_hex: hex::encode(nonce),
        ciphertext_hex: hex::encode(ciphertext),
    })
}

fn decrypt_wallet_contacts(
    enc: &EncryptedWalletContactsFile,
    wallet_master: &[u8; 64],
    view_key_encoded: &str,
    expected_address: &str,
) -> anyhow::Result<WalletContactsPlaintext> {
    if enc.version != WALLET_CONTACTS_VERSION {
        anyhow::bail!("unsupported wallet contacts version {}", enc.version);
    }
    let nonce_bytes = hex::decode(&enc.nonce_hex)?;
    if nonce_bytes.len() != 24 {
        anyhow::bail!("invalid wallet contacts nonce length");
    }
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&nonce_bytes);
    let ciphertext = hex::decode(&enc.ciphertext_hex)?;

    let (k_aes_raw, aes_nonce, k_chacha_raw) =
        expand_contacts_keys(wallet_master, view_key_encoded, &nonce);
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
            .map_err(|_| anyhow::anyhow!("wallet contacts outer decryption failed"))?,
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
        .map_err(|_| anyhow::anyhow!("wallet contacts inner decryption failed"))?,
    );

    let (contacts, _): (WalletContactsPlaintext, usize) =
        bincode::serde::decode_from_slice(pt.as_slice(), bincode::config::standard())
            .map_err(|e| anyhow::anyhow!("wallet contacts decode failed: {e}"))?;
    if contacts.version != WALLET_CONTACTS_VERSION || contacts.wallet_address != expected_address {
        anyhow::bail!("wallet contacts metadata mismatch");
    }
    Ok(contacts)
}

fn load_wallet_contacts(
    wallet_path: &Path,
    wallet_master: &[u8; 64],
    keys: &StealthWalletKeys,
    wallet_address: &str,
) -> anyhow::Result<WalletContactsPlaintext> {
    let path = wallet_contacts_path(wallet_path);
    if !path.exists() {
        return Ok(WalletContactsPlaintext {
            version: WALLET_CONTACTS_VERSION,
            wallet_address: wallet_address.to_string(),
            entries: BTreeMap::new(),
        });
    }
    let text = std::fs::read_to_string(&path)
        .map_err(|e| anyhow::anyhow!("failed to read contacts at {}: {e}", path.display()))?;
    let enc: EncryptedWalletContactsFile = serde_json::from_str(&text)
        .map_err(|e| anyhow::anyhow!("invalid contacts file at {}: {e}", path.display()))?;
    let vk_enc = Zeroizing::new(keys.view_keys().encode());
    decrypt_wallet_contacts(&enc, wallet_master, vk_enc.as_str(), wallet_address)
}

fn save_wallet_contacts(
    wallet_path: &Path,
    contacts: &WalletContactsPlaintext,
    wallet_master: &[u8; 64],
    keys: &StealthWalletKeys,
) -> anyhow::Result<()> {
    let path = wallet_contacts_path(wallet_path);
    let vk_enc = Zeroizing::new(keys.view_keys().encode());
    let enc = encrypt_wallet_contacts(contacts, wallet_master, vk_enc.as_str())?;
    let json = serde_json::to_string_pretty(&enc)?;
    write_file_atomic_secure(&path, json.as_bytes())
}

fn resolve_recipient(
    to: &str,
    wallet_path: &Path,
    wallet_master: &[u8; 64],
    keys: &StealthWalletKeys,
    wallet_address: &str,
) -> anyhow::Result<(StealthAddress, String)> {
    let trimmed = to.trim();
    if trimmed.starts_with("skrv1") {
        let addr = StealthAddress::decode(trimmed)?;
        return Ok((addr, short_addr(trimmed)));
    }
    let contacts = load_wallet_contacts(wallet_path, wallet_master, keys, wallet_address)?;
    let stored = contacts.entries.get(trimmed).ok_or_else(|| {
        anyhow::anyhow!(
            "unknown contact '{trimmed}' (pass a full skrv1... address or add it with `skrv-cli contacts add`)"
        )
    })?;
    let addr = StealthAddress::decode(stored)?;
    Ok((addr, format!("{trimmed} ({})", short_addr(stored))))
}

/// Derive cache encryption keys from BOTH the unlocked wallet password master key AND view key.
fn expand_cache_keys(
    wallet_master: &[u8; 64],
    view_key_encoded: &str,
    nonce24: &[u8; 24],
) -> ([u8; 32], [u8; 12], [u8; 32]) {
    let mut s3 = Sha3_512::new();
    s3.update(b"SKERV_WALLET_CACHE_V2_AES256_SHA3");
    s3.update(wallet_master);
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
    b3.update(b"SKERV_WALLET_CACHE_V2_XCHACHA20_B3");
    b3.update(wallet_master);
    b3.update(view_key_encoded.as_bytes());
    let k_chacha = *b3.finalize().as_bytes();
    (k_aes, aes_nonce, k_chacha)
}

fn encrypt_wallet_cache(
    cache: &WalletCachePlaintext,
    wallet_master: &[u8; 64],
    view_key_encoded: &str,
) -> anyhow::Result<EncryptedWalletCacheFile> {
    let mut nonce = [0u8; 24];
    getrandom::fill(&mut nonce)?;
    let (k_aes_raw, aes_nonce, k_chacha_raw) =
        expand_cache_keys(wallet_master, view_key_encoded, &nonce);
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
        .map_err(|_| anyhow::anyhow!("wallet cache inner encryption failed"))?,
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
        .map_err(|_| anyhow::anyhow!("wallet cache outer encryption failed"))?;

    Ok(EncryptedWalletCacheFile {
        version: WALLET_CACHE_VERSION,
        nonce_hex: hex::encode(nonce),
        ciphertext_hex: hex::encode(ciphertext),
    })
}

fn decrypt_wallet_cache(
    enc: &EncryptedWalletCacheFile,
    wallet_master: &[u8; 64],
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

    let (k_aes_raw, aes_nonce, k_chacha_raw) =
        expand_cache_keys(wallet_master, view_key_encoded, &nonce);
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
        anyhow::bail!("wallet cache tree integrity check failed");
    }
    Ok(cache)
}

fn load_wallet_cache(
    cache_path: &Path,
    wallet_master: &[u8; 64],
    view_key_encoded: &str,
    expected_address: &str,
) -> Option<WalletCachePlaintext> {
    let text = std::fs::read_to_string(cache_path).ok()?;
    let enc: EncryptedWalletCacheFile = serde_json::from_str(&text).ok()?;
    decrypt_wallet_cache(&enc, wallet_master, view_key_encoded, expected_address).ok()
}

fn save_wallet_cache(
    cache_path: &Path,
    cache: &WalletCachePlaintext,
    wallet_master: &[u8; 64],
    view_key_encoded: &str,
) -> anyhow::Result<()> {
    let enc = encrypt_wallet_cache(cache, wallet_master, view_key_encoded)?;
    let json = serde_json::to_vec(&enc)?;
    write_file_atomic_secure(cache_path, &json)
}

/// Stream archival outputs page-by-page (constant page RAM, prints live progress on TTY).
/// Returns `Ok(true)` if all pages were contiguous and consumed, `Ok(false)` if callback aborted.
async fn stream_archival_pages<F>(
    client: &reqwest::Client,
    rpc_base: &str,
    from_height: u64,
    to_height: u64,
    mut on_page: F,
) -> anyhow::Result<bool>
where
    F: FnMut(Vec<ArchivedStealthRecord>) -> bool,
{
    if from_height > to_height {
        return Ok(true);
    }
    let show_progress = io::stderr().is_terminal() && to_height.saturating_sub(from_height) >= 50;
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
        let mut page: Vec<ArchivedStealthRecord> = resp.json().await?;
        let last_h = server_last_h
            .or_else(|| page.last().map(|r| r.block_height))
            .unwrap_or(end);
        page.sort_by_key(|r| r.aocl_leaf_index);
        if !on_page(page) {
            if show_progress {
                eprintln!();
            }
            return Ok(false);
        }
        if show_progress {
            eprint!("\rScanning blocks {last_h}/{to_height}...");
            let _ = io::stderr().flush();
        }
        let next_cursor = if last_h < end {
            last_h.saturating_add(1)
        } else {
            end.saturating_add(1)
        };
        if end == u64::MAX || next_cursor <= cursor {
            break;
        }
        cursor = next_cursor;
    }
    if show_progress {
        eprintln!("\rScanning blocks {to_height}/{to_height}... done.");
    }
    Ok(true)
}

async fn check_nullifiers_privacy_padded(
    client: &reqwest::Client,
    rpc_base: &str,
    nullifiers: &[String],
) -> anyhow::Result<HashSet<String>> {
    let mut spent_set: HashSet<String> = HashSet::new();
    for chunk in nullifiers.chunks(2_048) {
        let mut nf_list: Vec<String> = chunk.to_vec();
        let decoy_count = nf_list.len().clamp(16, 512);
        for _ in 0..decoy_count {
            let mut rnd = [0u8; 40];
            getrandom::fill(&mut rnd).map_err(|e| anyhow::anyhow!("OS CSPRNG failed: {e}"))?;
            nf_list.push(bytes40_to_canonical_zk(&rnd).to_hex());
        }
        for i in (1..nf_list.len()).rev() {
            let mut b = [0u8; 8];
            getrandom::fill(&mut b).map_err(|e| anyhow::anyhow!("OS CSPRNG failed: {e}"))?;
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
    Ok(spent_set)
}

/// Synchronize owned notes via encrypted incremental cache + streaming page-by-page fallback.
/// Returns `(status, all_owned_notes_with_spent_flag, optional_merkle_tree)`.
async fn sync_owned_notes(
    client: &reqwest::Client,
    rpc_base: &str,
    keys: &StealthWalletKeys,
    wallet_master: &[u8; 64],
    wallet_path: &Path,
    use_cache: bool,
    build_merkle_tree: bool,
) -> anyhow::Result<(NodeStatus, Vec<(OwnedNote, bool)>, Option<LocalAoclTree>)> {
    let my_addr = keys.public_address().encode();
    let vk_enc = Zeroizing::new(keys.view_keys().encode());
    let scanner = keys.scanner();
    let cache_path = wallet_cache_path(wallet_path);

    let mut cached: Option<WalletCachePlaintext> = if use_cache {
        load_wallet_cache(&cache_path, wallet_master, vk_enc.as_str(), &my_addr)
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
        let expected_root = ZkDigest::from_hex(&status.aocl_root)?;

        // Fast path: incremental sync from encrypted local cache (auto-recovers on reorg)
        if let Some(mut state) = cached.take() {
            if state.synced_height <= status.height {
                let mut incremental_ok = true;
                if state.synced_height < status.height {
                    if let Some(start_h) = state.synced_height.checked_add(1) {
                        incremental_ok =
                            stream_archival_pages(client, rpc_base, start_h, status.height, |page| {
                                for rec in page {
                                    let expected_idx = state.aocl_leaves.len() as u64;
                                    if rec.aocl_leaf_index != expected_idx {
                                        return false;
                                    }
                                    state.aocl_frontier.append(rec.output.commitment);
                                    state.aocl_leaves.push(rec.output.commitment);
                                    if let Ok(Some((note, owner_pk))) =
                                        scanner.try_scan_output(&rec.output)
                                    {
                                        if note.amount > 0 {
                                            state.owned_notes.push(CachedOwnedNote {
                                                block_height: rec.block_height,
                                                commitment: rec.output.commitment,
                                                note,
                                                owner_pk,
                                                aocl_leaf_index: expected_idx,
                                            });
                                        }
                                    }
                                }
                                true
                            })
                            .await?;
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
                        if let Err(e) =
                            save_wallet_cache(&cache_path, &state, wallet_master, vk_enc.as_str())
                        {
                            eprintln!("Warning: could not update wallet cache: {e}");
                        }
                    }
                    synced_result = Some((status, state));
                    break;
                }
            }
        }

        // Full streaming scan from block 0 (first run, --no-cache, or post-reorg recovery)
        let mut frontier = AoclFrontier::new();
        let mut leaves: Vec<ZkDigest> = Vec::new();
        let mut owned_cached: Vec<CachedOwnedNote> = Vec::new();

        let contiguous = stream_archival_pages(client, rpc_base, 0, status.height, |page| {
            for rec in page {
                let expected_idx = leaves.len() as u64;
                if rec.aocl_leaf_index != expected_idx {
                    return false;
                }
                frontier.append(rec.output.commitment);
                leaves.push(rec.output.commitment);
                if let Ok(Some((note, owner_pk))) = scanner.try_scan_output(&rec.output) {
                    if note.amount > 0 {
                        owned_cached.push(CachedOwnedNote {
                            block_height: rec.block_height,
                            commitment: rec.output.commitment,
                            note,
                            owner_pk,
                            aocl_leaf_index: expected_idx,
                        });
                    }
                }
            }
            true
        })
        .await?;

        if !contiguous || frontier.root() != expected_root {
            if attempt < 2 {
                continue;
            }
            anyhow::bail!(
                "output commitment tree root mismatch (node may be pruned or mid-reorg): local={} node={}",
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
            if let Err(e) =
                save_wallet_cache(&cache_path, &fresh_state, wallet_master, vk_enc.as_str())
            {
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
            anyhow::bail!("local output commitment tree root mismatch");
        }
        Some(tree)
    } else {
        None
    };

    let mut spend_secret = Zeroizing::new(keys.spend_secret_zk());
    let mut candidates = Vec::with_capacity(state.owned_notes.len());
    let mut nf_hexes = Vec::with_capacity(state.owned_notes.len());
    for cnote in state.owned_notes {
        let rr = NullifierAcc::build_real_removal_record(
            &cnote.commitment,
            cnote.aocl_leaf_index,
            &spend_secret,
        );
        let nf_hex = rr.nullifier_commitment.to_hex();
        nf_hexes.push(nf_hex.clone());
        candidates.push((
            nf_hex,
            OwnedNote {
                block_height: cnote.block_height,
                commitment: cnote.commitment,
                note: cnote.note,
                owner_pk: cnote.owner_pk,
                spend_secret: *spend_secret,
                aocl_leaf_index: cnote.aocl_leaf_index,
            },
        ));
    }
    spend_secret.zeroize();

    let spent_set = check_nullifiers_privacy_padded(client, rpc_base, &nf_hexes).await?;
    let all_notes: Vec<(OwnedNote, bool)> = candidates
        .into_iter()
        .map(|(nf, note)| {
            let is_spent = spent_set.contains(&nf);
            (note, is_spent)
        })
        .collect();

    Ok((status, all_notes, local_aocl))
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Init { force } => {
            let pw = resolve_password(&cli.password, true)?;
            let mut entropy = Zeroizing::new([0u8; 32]);
            getrandom::fill(entropy.as_mut())?;
            let mnemonic = Mnemonic::from_entropy_in(Language::English, entropy.as_slice())?;
            let phrase = Zeroizing::new(mnemonic.to_string());
            let mut seed = Zeroizing::new(mnemonic.to_seed(""));
            let keys = StealthWalletKeys::from_master_seed(seed.as_slice());
            seed.zeroize();
            let pub_addr = keys.public_address();
            let address = pub_addr.encode();

            let wf = encrypt_wallet_file(phrase.as_str(), &address, pw.as_str())?;
            write_wallet_secure(&cli.wallet, &wf, force)?;
            let _ = std::fs::remove_file(wallet_cache_path(&cli.wallet));
            let _ = std::fs::remove_file(wallet_contacts_path(&cli.wallet));

            println!("Wallet saved to {}", cli.wallet.display());
            println!("\n24-word seed phrase (write down and store offline):");
            print_mnemonic_grid(phrase.as_str());
            println!("\nAddress:\n{address}");
            println!("\nFingerprint: {}", pub_addr.fingerprint());
        }

        Commands::Recover {
            ref mnemonic,
            force,
        } => {
            let phrase = match mnemonic {
                Some(m) => {
                    eprintln!(
                        "Warning: passing --mnemonic on the command line may expose it in shell history or process lists."
                    );
                    Zeroizing::new(m.clone())
                }
                None => read_hidden_line("24-word seed phrase: ")?,
            };
            let parsed = Mnemonic::parse_in_normalized(Language::English, phrase.as_str())?;
            if parsed.word_count() != 24 {
                anyhow::bail!(
                    "expected a 24-word BIP-39 seed phrase (got {} words)",
                    parsed.word_count()
                );
            }
            let pw = resolve_password(&cli.password, true)?;
            let mut seed = Zeroizing::new(parsed.to_seed(""));
            let keys = StealthWalletKeys::from_master_seed(seed.as_slice());
            seed.zeroize();
            let pub_addr = keys.public_address();
            let address = pub_addr.encode();

            let norm_phrase = Zeroizing::new(parsed.to_string());
            let wf = encrypt_wallet_file(norm_phrase.as_str(), &address, pw.as_str())?;
            write_wallet_secure(&cli.wallet, &wf, force)?;
            let _ = std::fs::remove_file(wallet_cache_path(&cli.wallet));

            println!("Wallet recovered to {}", cli.wallet.display());
            println!("Address:\n{address}");
            println!("Fingerprint: {}", pub_addr.fingerprint());
        }

        Commands::Address { fingerprint } => {
            let wf = load_wallet_meta(&cli.wallet)?;
            if fingerprint {
                let addr = StealthAddress::decode(&wf.address)?;
                println!("{}", addr.fingerprint());
            } else {
                println!("{}", wf.address);
            }
        }

        Commands::Contacts { ref action } => {
            let (wf, keys, master) = load_wallet_keys(&cli.wallet, &cli.password)?;
            let mut contacts =
                load_wallet_contacts(&cli.wallet, &master, &keys, &wf.address)?;
            match action {
                ContactAction::Add {
                    name,
                    address,
                    force,
                } => {
                    validate_contact_name(name)?;
                    let parsed = StealthAddress::decode(address)?;
                    let canonical = parsed.encode();
                    if contacts.entries.contains_key(name) && !*force {
                        anyhow::bail!(
                            "contact '{name}' already exists (pass --force to overwrite)"
                        );
                    }
                    contacts.entries.insert(name.clone(), canonical);
                    save_wallet_contacts(&cli.wallet, &contacts, &master, &keys)?;
                    println!("Saved contact '{name}' (fingerprint: {})", parsed.fingerprint());
                }
                ContactAction::List => {
                    if contacts.entries.is_empty() {
                        println!("No saved contacts.");
                    } else {
                        println!("{:<20} {:<21} {}", "Alias", "Fingerprint", "Address");
                        for (name, addr_str) in &contacts.entries {
                            let fp = StealthAddress::decode(addr_str)
                                .map(|a| a.fingerprint())
                                .unwrap_or_else(|_| "INVALID".to_string());
                            println!("{:<20} {:<21} {}", name, fp, short_addr(addr_str));
                        }
                    }
                }
                ContactAction::Show { name, address_only } => {
                    let addr_str = contacts
                        .entries
                        .get(name)
                        .ok_or_else(|| anyhow::anyhow!("contact '{name}' not found"))?;
                    let parsed = StealthAddress::decode(addr_str)?;
                    if *address_only {
                        println!("{addr_str}");
                    } else {
                        println!("Alias:       {name}");
                        println!("Fingerprint: {}", parsed.fingerprint());
                        println!("Address:\n{addr_str}");
                    }
                }
                ContactAction::Remove { name } => {
                    if contacts.entries.remove(name).is_none() {
                        anyhow::bail!("contact '{name}' not found");
                    }
                    save_wallet_contacts(&cli.wallet, &contacts, &master, &keys)?;
                    println!("Removed contact '{name}'.");
                }
            }
        }

        Commands::ExportViewKey => {
            let (_, keys, _) = load_wallet_keys(&cli.wallet, &cli.password)?;
            let vk = Zeroizing::new(keys.view_keys().encode());
            println!("{}", vk.as_str());
        }

        Commands::WatchBalance { ref view_key } => {
            let vk_input = match view_key {
                Some(v) => {
                    eprintln!(
                        "Warning: passing --view-key on the command line may expose it in shell history or process lists."
                    );
                    Zeroizing::new(v.clone())
                }
                None => read_hidden_line("Watch-only key (skrvview1...): ")?,
            };
            let vk = StealthViewKeys::decode(vk_input.as_str())?;
            let scanner = vk.scanner();
            let (client, rpc_base) = build_rpc_client(&cli)?;

            let mut done = None;
            for attempt in 0..3 {
                let status: NodeStatus = client
                    .get(format!("{rpc_base}/status"))
                    .send()
                    .await?
                    .error_for_status()?
                    .json()
                    .await?;
                let expected_root = ZkDigest::from_hex(&status.aocl_root)?;

                let mut frontier = AoclFrontier::new();
                let mut expected_idx = 0u64;
                let mut count = 0usize;
                let mut unlocked = 0u64;
                let mut locked = 0u64;

                let contiguous =
                    stream_archival_pages(&client, &rpc_base, 0, status.height, |page| {
                        for rec in page {
                            if rec.aocl_leaf_index != expected_idx {
                                return false;
                            }
                            expected_idx += 1;
                            frontier.append(rec.output.commitment);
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
                        true
                    })
                    .await?;

                if !contiguous || frontier.root() != expected_root {
                    if attempt < 2 {
                        continue;
                    }
                    anyhow::bail!(
                        "output commitment tree root mismatch (node may be pruned or mid-reorg): local={} node={}",
                        frontier.root(),
                        expected_root
                    );
                }
                done = Some((status.height, count, unlocked, locked));
                break;
            }

            let (height, count, unlocked, locked) = done.unwrap();
            println!("Watch-only scan (incoming outputs only; spent outputs are not tracked):");
            println!("Chain height:      {height}");
            println!("Incoming notes:    {count}");
            println!("Incoming unlocked: {} SKRV", format_skrv(unlocked));
            println!("Incoming locked:   {} SKRV", format_skrv(locked));
        }

        Commands::Balance => {
            let (_, keys, master) = load_wallet_keys(&cli.wallet, &cli.password)?;
            let (client, rpc_base) = build_rpc_client(&cli)?;
            let (status, all_notes, _) = sync_owned_notes(
                &client,
                &rpc_base,
                &keys,
                &master,
                &cli.wallet,
                !cli.no_cache,
                false,
            )
            .await?;

            let mut unspent_count = 0usize;
            let mut mature: u64 = 0;
            let mut immature: u64 = 0;
            let mut mature_amounts: Vec<u64> = Vec::new();
            for (n, is_spent) in &all_notes {
                if *is_spent {
                    continue;
                }
                unspent_count += 1;
                if status.height >= n.note.unlock_height {
                    mature = mature.saturating_add(n.note.amount);
                    mature_amounts.push(n.note.amount);
                } else {
                    immature = immature.saturating_add(n.note.amount);
                }
            }
            mature_amounts.sort_unstable_by(|a, b| b.cmp(a));
            let max_single_tx: u64 = mature_amounts.iter().take(2).copied().sum();
            println!("Chain height:     {}", status.height);
            println!("Unspent notes:    {} ({} mature)", unspent_count, mature_amounts.len());
            println!("Mature balance:   {} SKRV", format_skrv(mature));
            println!("Locked balance:   {} SKRV", format_skrv(immature));
            println!("Current fee:      {} SKRV", format_skrv(status.uniform_fee));
            if mature_amounts.len() > 2 {
                println!(
                    "Max 1-tx spend:   {} SKRV (run `skrv-cli consolidate` to merge notes)",
                    format_skrv(max_single_tx)
                );
            }
        }

        Commands::History => {
            let (_, keys, master) = load_wallet_keys(&cli.wallet, &cli.password)?;
            let (client, rpc_base) = build_rpc_client(&cli)?;
            let (status, all_notes, _) = sync_owned_notes(
                &client,
                &rpc_base,
                &keys,
                &master,
                &cli.wallet,
                !cli.no_cache,
                false,
            )
            .await?;

            println!("Chain height: {}", status.height);
            if all_notes.is_empty() {
                println!("No notes found.");
                return Ok(());
            }
            println!("{:<10} {:<10} {:>18}  {}", "Block", "Unlock", "Amount (SKRV)", "Status");
            for (n, is_spent) in &all_notes {
                let state_str = if *is_spent {
                    "spent"
                } else if status.height >= n.note.unlock_height {
                    "unspent (mature)"
                } else {
                    "unspent (locked)"
                };
                println!(
                    "{:<10} {:<10} {:>18}  {}",
                    n.block_height,
                    n.note.unlock_height,
                    format_skrv(n.note.amount),
                    state_str
                );
            }
        }

        Commands::Consolidate { ref max_fee, yes } => {
            let (_, keys, master) = load_wallet_keys(&cli.wallet, &cli.password)?;
            let max_fee_atomic = parse_skrv_amount(max_fee)?;
            let (client, rpc_base) = build_rpc_client(&cli)?;
            let (status, all_notes, local_aocl_opt) = sync_owned_notes(
                &client,
                &rpc_base,
                &keys,
                &master,
                &cli.wallet,
                !cli.no_cache,
                true,
            )
            .await?;
            let local_aocl =
                local_aocl_opt.ok_or_else(|| anyhow::anyhow!("missing local commitment tree"))?;
            let fee = status.uniform_fee;
            if fee > max_fee_atomic {
                anyhow::bail!(
                    "node fee ({} SKRV) exceeds --max-fee ({} SKRV)",
                    format_skrv(fee),
                    format_skrv(max_fee_atomic)
                );
            }
            let mut mature_notes: Vec<&OwnedNote> = all_notes
                .iter()
                .filter(|(n, spent)| !*spent && status.height >= n.note.unlock_height)
                .map(|(n, _)| n)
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
            let summary = format!(
                "Consolidate 2 notes:\n  Inputs: {} SKRV\n  Fee:    {} SKRV\n  Output: {} SKRV (locked for {} blocks)",
                format_skrv(in_sum),
                format_skrv(fee),
                format_skrv(merged),
                MIN_OUTPUT_UNLOCK_OFFSET
            );
            if !confirm_action(&summary, yes)? {
                println!("Cancelled.");
                return Ok(());
            }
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
            yes,
        } => {
            let (wf, keys, master) = load_wallet_keys(&cli.wallet, &cli.password)?;
            let (recipient, recipient_label) =
                resolve_recipient(to, &cli.wallet, &master, &keys, &wf.address)?;
            let send_atomic = parse_skrv_amount(amount)?;
            let max_fee_atomic = parse_skrv_amount(max_fee)?;
            let (client, rpc_base) = build_rpc_client(&cli)?;

            let (status, all_notes, local_aocl_opt) = sync_owned_notes(
                &client,
                &rpc_base,
                &keys,
                &master,
                &cli.wallet,
                !cli.no_cache,
                true,
            )
            .await?;
            let local_aocl =
                local_aocl_opt.ok_or_else(|| anyhow::anyhow!("missing local commitment tree"))?;
            let fee = status.uniform_fee;
            if fee > max_fee_atomic {
                anyhow::bail!(
                    "node fee ({} SKRV) exceeds --max-fee ({} SKRV); pass a higher --max-fee if intended",
                    format_skrv(fee),
                    format_skrv(max_fee_atomic)
                );
            }
            let required = send_atomic.saturating_add(fee);

            let mut mature_notes: Vec<&OwnedNote> = all_notes
                .iter()
                .filter(|(n, spent)| !*spent && status.height >= n.note.unlock_height)
                .map(|(n, _)| n)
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
            let summary = format!(
                "Transaction summary:\n  To:          {}\n  Fingerprint: {}\n  Amount:      {} SKRV\n  Fee:         {} SKRV\n  Change:      {} SKRV\n  Total:       {} SKRV",
                recipient_label,
                recipient.fingerprint(),
                format_skrv(send_atomic),
                format_skrv(fee),
                format_skrv(change),
                format_skrv(required),
            );
            if !confirm_action(&summary, yes)? {
                println!("Cancelled.");
                return Ok(());
            }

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

    let ((out0, note0, pk0), (out1, note1, pk1)) = if random_bool()? {
        ((o_primary, n_primary, pk_primary), (o_change, n_change, pk_change))
    } else {
        ((o_change, n_change, pk_change), (o_primary, n_primary, pk_primary))
    };
    let outputs_payload_hash =
        Transaction::compute_outputs_payload_hash(&[out0.clone(), out1.clone()]);

    let make_input = |opt: Option<&&OwnedNote>|
        -> anyhow::Result<(TxInputData, NoteWitness, Option<AoclAuthPath>)> {
        match opt {
            Some(n) => {
                let path = local_aocl.auth_path(n.aocl_leaf_index).ok_or_else(|| {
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
                    Some(path),
                ))
            }
            None => {
                let (rr, dummy_rand) = NullifierAcc::build_dummy_removal_record()?;
                Ok((
                    TxInputData { removal_record: rr },
                    NoteWitness::dummy_with_randomness(dummy_rand),
                    None,
                ))
            }
        }
    };

    let (i0, w0, p0) = make_input(chosen.first())?;
    let (i1, w1, p1) = make_input(chosen.get(1))?;
    let ((tx_in0, w_in0, path0), (tx_in1, w_in1, path1)) = if random_bool()? {
        ((i0, w0, p0), (i1, w1, p1))
    } else {
        ((i1, w1, p1), (i0, w0, p0))
    };

    let anchor_root = ZkDigest::from_hex(&status.aocl_root)?;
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
        fee,
    };

    eprintln!("Generating 160-bit ZK-STARK proof...");
    let proof = StarkProver::prove(&pub_inputs, &witness, [path0, path1])?;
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
    fn test_wallet_encryption_and_tamper_rejection() {
        let mut entropy = [42u8; 32];
        let mnemonic = Mnemonic::from_entropy_in(Language::English, &entropy).unwrap();
        entropy.zeroize();
        let phrase = mnemonic.to_string();
        let seed = mnemonic.to_seed("");
        let keys = StealthWalletKeys::from_master_seed(&seed);
        let addr = keys.public_address().encode();

        let wf = encrypt_wallet_file(&phrase, &addr, "strong-passphrase-123").unwrap();
        assert_eq!(wf.version, WALLET_FILE_VERSION);
        assert_eq!(wf.salt_hex.len(), 64);
        let json = serde_json::to_string(&wf).unwrap();
        assert!(!json.contains(phrase.split_whitespace().next().unwrap()));

        let (recovered, _) = decrypt_wallet_file(&wf, "strong-passphrase-123").unwrap();
        assert_eq!(recovered.public_address().encode(), addr);
        assert!(decrypt_wallet_file(&wf, "wrong-password").is_err());

        let mut old_ver = encrypt_wallet_file(&phrase, &addr, "strong-passphrase-123").unwrap();
        old_ver.version = 1;
        assert!(decrypt_wallet_file(&old_ver, "strong-passphrase-123").is_err());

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
        let master = [0x5Au8; 64];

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
                block_height: 1,
                commitment: out0.commitment,
                note: note0,
                owner_pk: pk0,
                aocl_leaf_index: idx,
            }],
        };

        let enc = encrypt_wallet_cache(&state, &master, &vk_enc).unwrap();
        let dec = decrypt_wallet_cache(&enc, &master, &vk_enc, &addr).unwrap();
        assert_eq!(dec.synced_height, 1);
        assert_eq!(dec.synced_aocl_root, root);
        assert_eq!(dec.aocl_leaves.len(), 1);
        assert_eq!(dec.owned_notes.len(), 1);
        assert_eq!(dec.owned_notes[0].note.amount, 123_456);
        assert_eq!(dec.owned_notes[0].block_height, 1);

        // Wrong wallet password master key MUST fail (even with leaked view key!)
        let wrong_master = [0xA5u8; 64];
        assert!(decrypt_wallet_cache(&enc, &wrong_master, &vk_enc, &addr).is_err());

        // Wrong address (AAD mismatch) MUST fail
        assert!(decrypt_wallet_cache(&enc, &master, &vk_enc, "skrv1wrong").is_err());

        // Wrong view key MUST fail
        let other = StealthWalletKeys::from_master_seed(b"other-wallet-cache-seed-material!");
        assert!(decrypt_wallet_cache(&enc, &master, &other.view_keys().encode(), &addr).is_err());

        // Tampered ciphertext MUST fail
        let mut tampered = enc;
        let mut raw_ct = hex::decode(&tampered.ciphertext_hex).unwrap();
        raw_ct[0] ^= 0x01;
        tampered.ciphertext_hex = hex::encode(raw_ct);
        assert!(decrypt_wallet_cache(&tampered, &master, &vk_enc, &addr).is_err());
    }

    #[test]
    fn test_encrypted_contacts_roundtrip_and_tamper_rejection() {
        assert!(validate_contact_name("alice").is_ok());
        assert!(validate_contact_name("cold-vault_1.main").is_ok());
        assert!(validate_contact_name("").is_err());
        assert!(validate_contact_name("bad alias").is_err());
        assert!(validate_contact_name("skrv1anything").is_err());
        assert!(validate_contact_name("SKRV1UPPER").is_err());

        let owner = StealthWalletKeys::from_master_seed(b"contacts-owner-seed-material-32!");
        let alice = StealthWalletKeys::from_master_seed(b"contacts-alice-seed-material-32!");
        let owner_addr = owner.public_address().encode();
        let alice_addr = alice.public_address().encode();
        let vk_enc = owner.view_keys().encode();
        let master = [0x3Cu8; 64];

        let mut entries = BTreeMap::new();
        entries.insert("alice".to_string(), alice_addr.clone());
        let book = WalletContactsPlaintext {
            version: WALLET_CONTACTS_VERSION,
            wallet_address: owner_addr.clone(),
            entries,
        };

        let enc = encrypt_wallet_contacts(&book, &master, &vk_enc).unwrap();
        let dec = decrypt_wallet_contacts(&enc, &master, &vk_enc, &owner_addr).unwrap();
        assert_eq!(dec, book);
        assert_eq!(
            StealthAddress::decode(&dec.entries["alice"]).unwrap().fingerprint(),
            alice.public_address().fingerprint()
        );

        let wrong_master = [0xC3u8; 64];
        assert!(decrypt_wallet_contacts(&enc, &wrong_master, &vk_enc, &owner_addr).is_err());
        assert!(decrypt_wallet_contacts(&enc, &master, &vk_enc, "skrv1wrong").is_err());
        assert!(
            decrypt_wallet_contacts(&enc, &master, &alice.view_keys().encode(), &owner_addr)
                .is_err()
        );

        let mut tampered = enc;
        let mut raw_ct = hex::decode(&tampered.ciphertext_hex).unwrap();
        raw_ct[0] ^= 0x01;
        tampered.ciphertext_hex = hex::encode(raw_ct);
        assert!(decrypt_wallet_contacts(&tampered, &master, &vk_enc, &owner_addr).is_err());
    }
}
