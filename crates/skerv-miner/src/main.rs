//! `skrv-miner` — Production CPU-Only RandomX Miner for Skerv (SKRV).
//!
//! Features:
//! - Upstream C++ RandomX (`Light` 256 MiB mode by default; `--fast` 2.1 GiB dataset option).
//! - Cryptographically randomized starting nonces (prevents duplicate work across miners).
//! - Authenticated RPC (`--rpc-cookie` / `--rpc-token` / `SKERV_RPC_TOKEN`) AND
//!   zero-TCP Unix Domain Socket support (`--rpc-unix`).
//! - Live template watcher: aborts stale work within 3 seconds whenever a new tip arrives,
//!   new transactions enter the mempool, or 30 seconds elapse (keeping ASERT/MTP timestamps fresh).

use clap::Parser;
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION};
use serde::Deserialize;
use skerv_core::{Block, Hash};
use skerv_pow::{PowMode, RandomXEngine};
use std::path::PathBuf;
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc,
};
use std::time::{Duration, Instant};
use tracing::{info, warn};

const MAX_TEMPLATE_AGE_SECS: u64 = 30;

#[derive(Parser, Debug)]
#[command(name = "skrv-miner", about = "Skerv (SKRV) CPU Proof-of-Work miner")]
struct Args {
    /// Local skrvd RPC URL (default 127.0.0.1; ignored when --rpc-unix is set).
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

    /// Miner NIST Level 5 stealth receiving address (`skrv1...`).
    #[arg(long)]
    address: String,

    /// Number of CPU mining threads.
    #[arg(long, default_value_t = 2)]
    threads: usize,

    /// Use RandomX Fast mode (~2.1 GiB RAM) for maximum hashrate on dedicated machines.
    /// Default is Light mode (~256 MiB RAM) so any PC or small VPS can mine out of the box.
    #[arg(long, default_value_t = false)]
    fast: bool,

    /// Explicitly select RandomX Light mode (~256 MiB RAM; now the default).
    #[arg(long, default_value_t = false, hide = true)]
    light: bool,

    /// Optional maximum number of blocks to mine before exiting (0 = infinite).
    #[arg(long, default_value_t = 0)]
    max_blocks: u64,
}

#[derive(Deserialize)]
struct TemplateResponse {
    block: Block,
    seed_key_hex: String,
    #[serde(default)]
    eligible_mempool_size: usize,
}

#[derive(Deserialize)]
struct StatusPoll {
    tip_hash: String,
    #[serde(default)]
    eligible_mempool_size: usize,
}

#[derive(Deserialize)]
struct SubmitResponse {
    accepted: bool,
    outcome: Option<String>,
}

fn random_nonce_offset() -> anyhow::Result<u64> {
    let mut buf = [0u8; 8];
    getrandom::fill(&mut buf).map_err(|e| anyhow::anyhow!("CSPRNG failed: {e}"))?;
    Ok(u64::from_le_bytes(buf))
}

fn load_rpc_token(args: &Args) -> anyhow::Result<String> {
    if let Some(ref t) = args.rpc_token {
        return Ok(t.trim().to_string());
    }
    let raw = std::fs::read_to_string(&args.rpc_cookie).map_err(|e| {
        anyhow::anyhow!(
            "failed to read RPC cookie at {} ({e}); pass --rpc-cookie or --rpc-token",
            args.rpc_cookie.display()
        )
    })?;
    Ok(raw.trim().to_string())
}

fn build_rpc_client(args: &Args, token: &str) -> anyhow::Result<(reqwest::Client, String)> {
    let mut headers = HeaderMap::new();
    headers.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {token}"))?,
    );
    let mut builder = reqwest::Client::builder()
        .default_headers(headers)
        .timeout(Duration::from_secs(30));

    let base_url = if let Some(ref sock) = args.rpc_unix {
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
        args.rpc.trim_end_matches('/').to_string()
    };

    Ok((builder.build()?, base_url))
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();
    let mut token = loop {
        match load_rpc_token(&args) {
            Ok(t) => break t,
            Err(e) => {
                warn!("Waiting for RPC credentials ({e}), retrying in 2s...");
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    };
    let (mut client, mut rpc_base) = build_rpc_client(&args, &token)?;
    let pow_mode = if args.fast && !args.light {
        PowMode::Fast
    } else {
        PowMode::Light
    };
    let engine = Arc::new(RandomXEngine::new(pow_mode));
    let mut mined_blocks = 0u64;

    info!(
        rpc = %rpc_base,
        unix_socket = ?args.rpc_unix,
        threads = args.threads,
        mode = ?pow_mode,
        "Starting authenticated Skerv RandomX CPU miner"
    );

    loop {
        if args.max_blocks > 0 && mined_blocks >= args.max_blocks {
            info!("Reached max_blocks ({}), exiting", args.max_blocks);
            break;
        }

        let resp = match client
            .post(format!("{rpc_base}/get_block_template"))
            .json(&serde_json::json!({ "miner_address": args.address }))
            .send()
            .await
        {
            Ok(r) if r.status().is_success() => match r.json::<TemplateResponse>().await {
                Ok(tpl) => tpl,
                Err(e) => {
                    warn!("Invalid template response ({e}), retrying...");
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    continue;
                }
            },
            Ok(r) if r.status() == reqwest::StatusCode::UNAUTHORIZED => {
                warn!("RPC returned 401 Unauthorized; reloading RPC cookie and retrying...");
                if let Ok(new_tok) = load_rpc_token(&args) {
                    if let Ok((new_client, new_base)) = build_rpc_client(&args, &new_tok) {
                        token = new_tok;
                        let _ = &token;
                        client = new_client;
                        rpc_base = new_base;
                    }
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            }
            Ok(r) => {
                let status = r.status();
                let body = r.text().await.unwrap_or_default();
                warn!("Template request failed ({status}): {body}, retrying...");
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            }
            Err(e) => {
                warn!("RPC unreachable ({e}), retrying...");
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            }
        };

        let template = resp.block;
        let seed_key = match Hash::from_hex(&resp.seed_key_hex) {
            Ok(k) => k,
            Err(e) => {
                warn!("Malformed seed_key_hex from node ({e}), retrying...");
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            }
        };
        let height = template.header.height;
        let prev_hash_hex = template.header.prev_hash.to_hex();
        let template_txs = template.transactions.len();
        let baseline_eligible = resp.eligible_mempool_size.max(template_txs);
        let template_has_room = resp.eligible_mempool_size <= template_txs
            && template.serialized_size().saturating_add(131_072) < skerv_core::MAX_BLOCK_SIZE;
        let target = template.header.target;
        let eng_warm = Arc::clone(&engine);
        let _ = tokio::task::spawn_blocking(move || eng_warm.ensure_seed(seed_key)).await;

        info!(
            height,
            txs = template_txs,
            target = format!("{target:032x}"),
            "Mining block template"
        );

        let stop_flag = Arc::new(AtomicBool::new(false));
        let hashes = Arc::new(AtomicU64::new(0));
        let start = Instant::now();
        let base_nonce = random_nonce_offset()?;

        // Background watcher aborts stale mining if:
        // 1. A new chain tip arrives from the network, OR
        // 2. More fee-eligible transactions enter the mempool than in the current template
        //    (uses `eligible_mempool_size`, immune to wrong-fee template-thrashing DoS!), OR
        // 3. 30 seconds elapse (keeps block timestamp fresh for ASERT & MTP-11).
        let watcher_stop = Arc::clone(&stop_flag);
        let watcher_client = client.clone();
        let watcher_rpc = rpc_base.clone();
        let watcher_prev = prev_hash_hex.clone();
        let watcher = tokio::spawn(async move {
            let template_created = Instant::now();
            let mut ticker = tokio::time::interval(Duration::from_secs(3));
            ticker.tick().await;
            while !watcher_stop.load(Ordering::Relaxed) {
                ticker.tick().await;
                if watcher_stop.load(Ordering::Relaxed) {
                    break;
                }
                if template_created.elapsed() >= Duration::from_secs(MAX_TEMPLATE_AGE_SECS) {
                    info!("Refreshing block template to keep timestamp fresh");
                    watcher_stop.store(true, Ordering::SeqCst);
                    break;
                }
                if let Ok(r) = watcher_client
                    .get(format!("{watcher_rpc}/status"))
                    .send()
                    .await
                {
                    if r.status() == reqwest::StatusCode::UNAUTHORIZED {
                        warn!("Watcher received 401; aborting template to reload RPC cookie");
                        watcher_stop.store(true, Ordering::SeqCst);
                        break;
                    }
                    if let Ok(st) = r.json::<StatusPoll>().await {
                        let tip_changed = st.tip_hash != watcher_prev;
                        let new_eligible_tx =
                            template_has_room && st.eligible_mempool_size > baseline_eligible;
                        if tip_changed || new_eligible_tx {
                            info!("Chain tip or eligible mempool updated; refreshing block template");
                            watcher_stop.store(true, Ordering::SeqCst);
                            break;
                        }
                    }
                }
            }
        });

        let mut handles = Vec::new();
        let num_threads = args.threads.max(1);
        for tid in 0..num_threads {
            let mut blk = template.clone();
            let eng = Arc::clone(&engine);
            let flag = Arc::clone(&stop_flag);
            let hash_counter = Arc::clone(&hashes);
            let step = num_threads as u64;
            let start_nonce = base_nonce.wrapping_add(tid as u64);

            handles.push(tokio::task::spawn_blocking(move || {
                let Ok(worker) = eng.try_create_worker(seed_key) else {
                    return None;
                };
                let mut nonce = start_nonce;
                while !flag.load(Ordering::Relaxed) {
                    blk.header.nonce = nonce;
                    let h = worker.hash_header(&blk.header);
                    hash_counter.fetch_add(1, Ordering::Relaxed);
                    if h.top_u128() <= target {
                        flag.store(true, Ordering::SeqCst);
                        return Some(blk);
                    }
                    nonce = nonce.wrapping_add(step);
                }
                None
            }));
        }

        let mut solved: Option<Block> = None;
        for h in handles {
            if let Ok(Some(blk)) = h.await {
                solved = Some(blk);
            }
        }
        stop_flag.store(true, Ordering::SeqCst);
        watcher.abort();

        if let Some(blk) = solved {
            let elapsed = start.elapsed().as_secs_f64().max(0.001);
            let total_hashes = hashes.load(Ordering::Relaxed);
            let hps = (total_hashes as f64) / elapsed;
            info!(
                height,
                nonce = blk.header.nonce,
                hashrate_hps = format!("{hps:.1}"),
                "Found valid PoW solution, submitting block"
            );

            // Retry submit once after reloading `.rpc_cookie` on 401 so mined blocks are NEVER lost on node restart!
            for attempt in 0..2 {
                match client
                    .post(format!("{rpc_base}/submit_block"))
                    .json(&blk)
                    .send()
                    .await
                {
                    Ok(submit) if submit.status().is_success() => {
                        let parsed = submit.json::<SubmitResponse>().await.ok();
                        if parsed.as_ref().map(|p| p.accepted).unwrap_or(false) {
                            mined_blocks += 1;
                            info!(
                                height,
                                total_mined = mined_blocks,
                                outcome = ?parsed.and_then(|p| p.outcome),
                                "Block accepted by node"
                            );
                        } else {
                            warn!("Block not accepted into chain: {:?}", parsed.and_then(|p| p.outcome));
                        }
                        break;
                    }
                    Ok(submit)
                        if submit.status() == reqwest::StatusCode::UNAUTHORIZED && attempt == 0 =>
                    {
                        warn!("Submit returned 401; reloading RPC cookie and retrying submission...");
                        if let Ok(new_tok) = load_rpc_token(&args) {
                            if let Ok((new_client, new_base)) = build_rpc_client(&args, &new_tok) {
                                token = new_tok;
                                let _ = &token;
                                client = new_client;
                                rpc_base = new_base;
                                continue;
                            }
                        }
                        break;
                    }
                    Ok(submit) => {
                        warn!(
                            "Block rejected ({}): {}",
                            submit.status(),
                            submit.text().await.unwrap_or_default()
                        );
                        break;
                    }
                    Err(e) => {
                        warn!("Failed to submit block to node ({e}), continuing...");
                        break;
                    }
                }
            }
        }
    }

    Ok(())
}
