//! `skrv-miner` — Skerv (SKRV) CPU RandomX miner.

use clap::{Parser, ValueEnum};
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION};
use serde::Deserialize;
use skerv_core::{default_data_dir_for_network, Block, Hash, Network};
use skerv_pow::{PowMode, RandomXEngine, RandomXWorker};
use std::path::PathBuf;
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    mpsc as std_mpsc, Arc,
};
use std::time::{Duration, Instant};
use tokio::sync::oneshot;
use tracing::{error, info, warn};

const MAX_TEMPLATE_AGE_SECS: u64 = 30;
const MAX_SUBMIT_RETRIES: usize = 5;

#[derive(Clone, Copy, Debug, ValueEnum)]
enum CliNetwork {
    Mainnet,
    Testnet,
}

impl From<CliNetwork> for Network {
    fn from(n: CliNetwork) -> Self {
        match n {
            CliNetwork::Mainnet => Network::Mainnet,
            CliNetwork::Testnet => Network::Testnet,
        }
    }
}

#[derive(Parser, Debug)]
#[command(name = "skrv-miner", version, about = "Skerv (SKRV) CPU RandomX miner")]
struct Args {
    /// Network to mine on (mainnet uses skrv1... / port 19472; testnet uses skrvt1... / port 29472).
    #[arg(long, value_enum, default_value = "mainnet")]
    network: CliNetwork,

    /// Local skrvd RPC URL (default: http://127.0.0.1:19472 mainnet, :29472 testnet; ignored with --rpc-unix).
    #[arg(long)]
    rpc: Option<String>,

    /// Unix socket path for local RPC.
    #[arg(long)]
    rpc_unix: Option<PathBuf>,

    /// Path to skrvd's .rpc_cookie file (default: <data-dir>/.rpc_cookie).
    #[arg(long)]
    rpc_cookie: Option<PathBuf>,

    /// Explicit RPC bearer token (overrides --rpc-cookie).
    #[arg(long, env = "SKERV_RPC_TOKEN", hide_env_values = true)]
    rpc_token: Option<String>,

    /// Miner receiving address (`skrv1...` mainnet, `skrvt1...` testnet).
    #[arg(long)]
    address: Option<String>,

    /// Read miner receiving address from a file (default fallback: <data-dir>/miner.address).
    #[arg(long)]
    address_file: Option<PathBuf>,

    /// Number of CPU mining threads.
    #[arg(long, default_value_t = 2)]
    threads: usize,

    /// Use RandomX Fast mode (~2.1 GiB RAM; default is Light mode ~256 MiB RAM).
    #[arg(long, default_value_t = false, conflicts_with = "light")]
    fast: bool,

    /// Explicitly select RandomX Light mode (~256 MiB RAM; default).
    #[arg(long, default_value_t = false, hide = true, conflicts_with = "fast")]
    light: bool,

    /// Stop after mining this many blocks (0 = run continuously).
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

fn validate_address_shape(addr: &str, network: Network) -> anyhow::Result<()> {
    let expected_prefix = if network.is_testnet() { "skrvt1" } else { "skrv1" };
    if !addr.starts_with(expected_prefix) {
        anyhow::bail!(
            "invalid miner address for {}: must start with '{expected_prefix}'",
            network.as_str()
        );
    }
    if !(2_100..=2_350).contains(&addr.len()) {
        anyhow::bail!(
            "invalid miner address length ({} chars; expected ~2,213 Base58 chars)",
            addr.len()
        );
    }
    Ok(())
}

fn resolve_miner_address(args: &Args, network: Network) -> anyhow::Result<String> {
    let addr = if let Some(ref addr) = args.address {
        let trimmed = addr.trim();
        if !trimmed.is_empty() {
            trimmed.to_string()
        } else {
            anyhow::bail!("--address cannot be empty");
        }
    } else {
        let path = args
            .address_file
            .clone()
            .unwrap_or_else(|| default_data_dir_for_network(network).join("miner.address"));
        match std::fs::read_to_string(&path) {
            Ok(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    anyhow::bail!("miner address file {} is empty", path.display());
                }
                trimmed.to_string()
            }
            Err(e) => anyhow::bail!(
                "no miner address provided: pass --address <ADDR>, --address-file <PATH>, or save your address to {} ({e})",
                path.display()
            ),
        }
    };
    validate_address_shape(&addr, network)?;
    Ok(addr)
}

fn load_rpc_token(args: &Args, network: Network) -> anyhow::Result<String> {
    if let Some(ref t) = args.rpc_token {
        return Ok(t.trim().to_string());
    }
    let cookie_path = args
        .rpc_cookie
        .clone()
        .unwrap_or_else(|| default_data_dir_for_network(network).join(".rpc_cookie"));
    let raw = std::fs::read_to_string(&cookie_path).map_err(|e| {
        anyhow::anyhow!(
            "failed to read RPC cookie at {} ({e}); start skrvd or pass --rpc-cookie / --rpc-token",
            cookie_path.display()
        )
    })?;
    Ok(raw.trim().to_string())
}

fn build_rpc_client(
    args: &Args,
    network: Network,
    token: &str,
) -> anyhow::Result<(reqwest::Client, String)> {
    let mut headers = HeaderMap::new();
    headers.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {token}"))?,
    );
    #[allow(unused_mut)]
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
        let default_url = format!("http://127.0.0.1:{}", network.default_rpc_port());
        args.rpc
            .as_deref()
            .unwrap_or(&default_url)
            .trim_end_matches('/')
            .to_string()
    };

    Ok((builder.build()?, base_url))
}

struct WorkerJob {
    blk: Block,
    seed_key: Hash,
    target: u128,
    start_nonce: u64,
    step: u64,
    stop_flag: Arc<AtomicBool>,
    hashes: Arc<AtomicU64>,
    done_tx: oneshot::Sender<Result<Option<Block>, String>>,
}

/// Spawn persistent OS worker threads that retain their `RandomXWorker` across 30s template
/// refreshes (reinitializing only when the 2,048-block RandomX epoch `seed_key` changes).
fn spawn_persistent_workers(
    num_threads: usize,
    engine: Arc<RandomXEngine>,
) -> Vec<std_mpsc::SyncSender<WorkerJob>> {
    let mut senders = Vec::with_capacity(num_threads);
    for tid in 0..num_threads {
        let (tx, rx) = std_mpsc::sync_channel::<WorkerJob>(1);
        let eng = Arc::clone(&engine);
        std::thread::spawn(move || {
            let mut cached: Option<(Hash, RandomXWorker)> = None;
            while let Ok(mut job) = rx.recv() {
                let needs_new = cached
                    .as_ref()
                    .map(|(k, _)| *k != job.seed_key)
                    .unwrap_or(true);
                if needs_new {
                    // Drop old worker BEFORE creating new one so Fast-mode epoch memory frees cleanly.
                    cached = None;
                    match eng.try_create_worker(job.seed_key) {
                        Ok(w) => cached = Some((job.seed_key, w)),
                        Err(e) => {
                            error!(thread = tid, "Failed to create RandomX worker: {e}");
                            let _ = job.done_tx.send(Err(e));
                            continue;
                        }
                    }
                }
                let worker = &cached.as_ref().unwrap().1;
                let mut nonce = job.start_nonce;
                let mut found = None;
                let mut err_opt = None;
                while !job.stop_flag.load(Ordering::Relaxed) {
                    job.blk.header.nonce = nonce;
                    match worker.try_hash_header(&job.blk.header) {
                        Ok(h) => {
                            job.hashes.fetch_add(1, Ordering::Relaxed);
                            if h.top_u128() <= job.target {
                                job.stop_flag.store(true, Ordering::SeqCst);
                                found = Some(job.blk);
                                break;
                            }
                        }
                        Err(e) => {
                            err_opt = Some(e);
                            break;
                        }
                    }
                    nonce = nonce.wrapping_add(job.step);
                }
                let _ = match err_opt {
                    Some(e) => job.done_tx.send(Err(e)),
                    None => job.done_tx.send(Ok(found)),
                };
            }
        });
        senders.push(tx);
    }
    senders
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
    let network: Network = args.network.into();
    let miner_address = resolve_miner_address(&args, network)?;
    let num_threads = args.threads.max(1);
    let mut token = loop {
        match load_rpc_token(&args, network) {
            Ok(t) => break t,
            Err(e) => {
                warn!("Waiting for RPC credentials ({e}), retrying in 2s...");
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    };
    let (mut client, mut rpc_base) = build_rpc_client(&args, network, &token)?;
    let pow_mode = if args.fast && !args.light {
        PowMode::Fast
    } else {
        PowMode::Light
    };
    let engine = Arc::new(RandomXEngine::new(pow_mode));
    let worker_txs = spawn_persistent_workers(num_threads, Arc::clone(&engine));
    let mut mined_blocks = 0u64;

    info!(
        network = network.as_str(),
        rpc = %rpc_base,
        unix_socket = ?args.rpc_unix,
        threads = num_threads,
        mode = ?pow_mode,
        "Starting RandomX CPU miner"
    );

    loop {
        if args.max_blocks > 0 && mined_blocks >= args.max_blocks {
            info!("Reached max_blocks ({}), exiting", args.max_blocks);
            break;
        }

        let resp = match client
            .post(format!("{rpc_base}/get_block_template"))
            .json(&serde_json::json!({ "miner_address": miner_address }))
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
                if args.rpc_token.is_some() {
                    anyhow::bail!("RPC returned 401 Unauthorized for explicit --rpc-token");
                }
                warn!("RPC returned 401 Unauthorized; reloading RPC cookie and retrying...");
                if let Ok(new_tok) = load_rpc_token(&args, network) {
                    if let Ok((new_client, new_base)) = build_rpc_client(&args, network, &new_tok) {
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
                if status == reqwest::StatusCode::BAD_REQUEST
                    && body.contains("invalid miner stealth address")
                {
                    anyhow::bail!("node rejected miner address: {body}");
                }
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
        match tokio::task::spawn_blocking(move || eng_warm.ensure_seed(seed_key)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                error!(
                    mode = ?pow_mode,
                    "RandomX initialization failed: {e}. If using --fast without ~2.5 GiB free RAM, restart without --fast for Light mode (256 MiB)."
                );
                anyhow::bail!("RandomX initialization failed: {e}");
            }
            Err(e) => {
                error!("RandomX init task panicked: {e}");
                anyhow::bail!("RandomX init task failed: {e}");
            }
        }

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

        let mut done_rxs = Vec::with_capacity(num_threads);
        let mut dispatch_failed = false;
        for (tid, tx) in worker_txs.iter().enumerate() {
            let (done_tx, done_rx) = oneshot::channel();
            let job = WorkerJob {
                blk: template.clone(),
                seed_key,
                target,
                start_nonce: base_nonce.wrapping_add(tid as u64),
                step: num_threads as u64,
                stop_flag: Arc::clone(&stop_flag),
                hashes: Arc::clone(&hashes),
                done_tx,
            };
            if tx.send(job).is_err() {
                error!(thread = tid, "Persistent RandomX worker exited unexpectedly");
                dispatch_failed = true;
                stop_flag.store(true, Ordering::SeqCst);
                break;
            }
            done_rxs.push(done_rx);
        }

        let mut solved: Option<Block> = None;
        let mut worker_errors = 0usize;
        for rx in done_rxs {
            match rx.await {
                Ok(Ok(Some(blk))) => solved = Some(blk),
                Ok(Ok(None)) => {}
                Ok(Err(e)) => {
                    warn!("RandomX worker returned error: {e}");
                    worker_errors += 1;
                }
                Err(_) => {
                    error!("RandomX worker channel dropped unexpectedly");
                    worker_errors += 1;
                }
            }
        }
        stop_flag.store(true, Ordering::SeqCst);
        watcher.abort();

        let elapsed = start.elapsed().as_secs_f64().max(0.001);
        let total_hashes = hashes.load(Ordering::Relaxed);
        let hps = (total_hashes as f64) / elapsed;

        if dispatch_failed || worker_errors == num_threads {
            warn!("All mining workers encountered errors; backing off 2s before retry...");
            tokio::time::sleep(Duration::from_secs(2)).await;
            continue;
        }

        if let Some(blk) = solved {
            info!(
                height,
                nonce = blk.header.nonce,
                hashrate_hps = format!("{hps:.1}"),
                "Found valid PoW solution, submitting block"
            );

            // Retry submit up to MAX_SUBMIT_RETRIES on transient network/5xx errors or cookie reload on 401
            // so solved PoW blocks are NEVER discarded on transient disconnects!
            for attempt in 0..MAX_SUBMIT_RETRIES {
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
                            warn!("Block not accepted as canonical tip: {:?}", parsed.and_then(|p| p.outcome));
                        }
                        break;
                    }
                    Ok(submit)
                        if submit.status() == reqwest::StatusCode::UNAUTHORIZED
                            && args.rpc_token.is_none() =>
                    {
                        warn!("Submit returned 401; reloading RPC cookie and retrying submission...");
                        if let Ok(new_tok) = load_rpc_token(&args, network) {
                            if let Ok((new_client, new_base)) =
                                build_rpc_client(&args, network, &new_tok)
                            {
                                token = new_tok;
                                let _ = &token;
                                client = new_client;
                                rpc_base = new_base;
                                tokio::time::sleep(Duration::from_millis(500)).await;
                                continue;
                            }
                        }
                        break;
                    }
                    Ok(submit) if submit.status().is_server_error() && attempt + 1 < MAX_SUBMIT_RETRIES => {
                        warn!(
                            attempt = attempt + 1,
                            status = %submit.status(),
                            "Transient 5xx submitting block; retrying..."
                        );
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    }
                    Ok(submit) => {
                        warn!(
                            "Block rejected ({}): {}",
                            submit.status(),
                            submit.text().await.unwrap_or_default()
                        );
                        break;
                    }
                    Err(e) if attempt + 1 < MAX_SUBMIT_RETRIES => {
                        warn!(
                            attempt = attempt + 1,
                            "Transient error submitting block ({e}); retrying in 500ms..."
                        );
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    }
                    Err(e) => {
                        error!("Failed to submit block after {MAX_SUBMIT_RETRIES} attempts: {e}");
                        break;
                    }
                }
            }
        } else {
            info!(
                height,
                hashes = total_hashes,
                hashrate_hps = format!("{hps:.1}"),
                "Refreshing block template"
            );
        }
    }

    Ok(())
}
