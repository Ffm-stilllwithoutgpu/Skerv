//! Immutable Skerv (SKRV) protocol constants.

/// Protocol & RPC compatibility versions (exposed via `/status`).
pub const PROTOCOL_VERSION: u32 = 1;
pub const RPC_VERSION: u32 = 1;

/// Official currency name.
pub const CURRENCY_NAME: &str = "Skerv";
/// Official ticker symbol.
pub const CURRENCY_TICKER: &str = "SKRV";

/// Atomic units per 1 SKRV (10^8, 8 decimal places).
pub const ATOMIC_UNITS_PER_SKRV: u64 = 100_000_000;

/// Network magic bytes.
pub const MAINNET_MAGIC: [u8; 4] = [0x53, 0x4B, 0x52, 0x56]; // "SKRV"
pub const TESTNET_MAGIC: [u8; 4] = [0x53, 0x4B, 0x56, 0x54]; // "SKVT"

/// Default network ports.
pub const DEFAULT_P2P_PORT: u16 = 19471;
pub const DEFAULT_RPC_PORT: u16 = 19472;
pub const TESTNET_P2P_PORT: u16 = 29471;
pub const TESTNET_RPC_PORT: u16 = 29472;

/// Monetary schedule constants (strict u64 integer halving).
pub const INITIAL_BLOCK_SUBSIDY: u64 = 10 * ATOMIC_UNITS_PER_SKRV; // 1,000,000,000 atomic units
pub const HALVING_INTERVAL: u64 = 1_050_000; // ~3.99 years at 120s blocks
pub const EXACT_MAX_SUPPLY: u64 = 2_099_999_986_350_000; // 20,999,999.86350000 SKRV
pub const ACTIVE_EMISSION_ERAS: u64 = 30;

/// Uniform dynamic fee constants.
pub const FEE_FLOOR: u64 = 1_000; // 0.00001 SKRV
pub const TARGET_BLOCK_SIZE: usize = 2 * 1024 * 1024; // 2 MiB
pub const MAX_BLOCK_SIZE: usize = 4 * 1024 * 1024; // 4 MiB
/// Deterministic consensus weight per fixed 2-in/2-out transaction (independent of
/// randomized STARK proof byte length and invariant under archival proof pruning).
pub const CONSENSUS_TX_WEIGHT_BYTES: usize = 65_536; // 64 KiB (32 tx = 2 MiB target)
pub const FEE_SMOOTHING_WINDOW: usize = 100; // 100-slot FIFO ring buffer

/// Transaction shape & maturity rules.
pub const TX_INPUT_COUNT: usize = 2;
pub const TX_OUTPUT_COUNT: usize = 2;
pub const TRANSFER_MATURITY: u64 = 10; // 10 confirmations (~20 min)
pub const COINBASE_MATURITY: u64 = 60; // 60 confirmations (~2 hours)

/// Mutator Set & Mempool anchor window.
/// With `MUTATOR_SET_ANCHOR_WINDOW = 10` (~20 min mempool survival) and
/// `MIN_OUTPUT_UNLOCK_OFFSET = 20` (`10 + TRANSFER_MATURITY`), every transfer output is
/// guaranteed >= 10 confirmations even if created against the oldest valid anchor.
pub const MUTATOR_SET_ANCHOR_WINDOW: usize = 10; // Last 10 blocks (~20 min)
pub const MIN_OUTPUT_UNLOCK_OFFSET: u64 = (MUTATOR_SET_ANCHOR_WINDOW as u64) + TRANSFER_MATURITY; // 20 blocks (~40 min)

/// Default seed peer multiaddrs (empty until public seed nodes are operated).
pub const MAINNET_SEED_NODES: &[&str] = &[];
pub const TESTNET_SEED_NODES: &[&str] = &[];

/// Default OS-standard data directory (`~/.skerv` on Unix, `%APPDATA%\skerv` on Windows).
pub fn default_data_dir() -> std::path::PathBuf {
    #[cfg(windows)]
    {
        if let Ok(appdata) = std::env::var("APPDATA") {
            if !appdata.is_empty() {
                return std::path::PathBuf::from(appdata).join("skerv");
            }
        }
    }
    #[cfg(not(windows))]
    {
        if let Ok(home) = std::env::var("HOME") {
            if !home.is_empty() {
                return std::path::PathBuf::from(home).join(".skerv");
            }
        }
    }
    std::path::PathBuf::from("./skerv-data")
}

/// Network-scoped default data directory (`~/.skerv` for mainnet, `~/.skerv/testnet` for testnet).
pub fn default_data_dir_for_network(network: crate::Network) -> std::path::PathBuf {
    match network {
        crate::Network::Mainnet => default_data_dir(),
        crate::Network::Testnet => default_data_dir().join("testnet"),
    }
}

/// Consensus & ASERT difficulty parameters.
pub const TARGET_BLOCK_TIME_SECS: i64 = 120; // 2 minutes
pub const ASERT_HALF_LIFE_SECS: i64 = 3_600; // 1 hour (30 blocks) for responsive difficulty adjustment
pub const MTP_WINDOW: usize = 11; // Median Time Past over last 11 blocks
pub const MAX_FUTURE_BLOCK_TIME_SECS: i64 = 7_200; // 2 hours future cap (matches Bitcoin/Monero clock drift tolerance)

/// RandomX PoW epoch parameters.
pub const RANDOMX_DOMAIN_MAINNET: &[u8] = b"SKERV_MAINNET_RANDOMX_V1";
pub const RANDOMX_DOMAIN_TESTNET: &[u8] = b"SKERV_TESTNET_RANDOMX_V1";
pub const RANDOMX_EPOCH_BLOCKS: u64 = 2_048;
pub const RANDOMX_EPOCH_LAG: u64 = 64;

/// Pruning retention window for pruned nodes.
pub const PRUNED_RETAIN_BLOCKS: u64 = 2_048;

/// Maximum serialized size of a single ZK-STARK proof (1.5 MiB cap for 160-bit Triton VM FRI proof).
pub const MAX_STARK_PROOF_SIZE: usize = 1_572_864;
/// Maximum byte length of coinbase `extra_data` (anti-bloat cap).
pub const MAX_COINBASE_EXTRA_DATA: usize = 128;
/// Maximum number of transactions held in the node mempool (anti-OOM cap).
pub const MAX_MEMPOOL_TXS: usize = 4_096;
/// Maximum allowed wire message size for bincode deserialization (anti-deserialization-bomb cap).
pub const MAX_WIRE_MESSAGE_SIZE: usize = MAX_BLOCK_SIZE + 65_536;
/// Default maximum automatic reorg depth (full retained snapshot window so honest nodes never split).
pub const DEFAULT_MAX_REORG_DEPTH: u64 = PRUNED_RETAIN_BLOCKS;

/// Strict RPC anti-DoS query limits.
pub const MAX_RPC_ARCHIVAL_RANGE: u64 = 1_000;
pub const MAX_RPC_NULLIFIER_BATCH: usize = 4_096;

/// Strict P2P connection and peer misbehavior banning bounds (Bitcoin Core / Monero hardening).
pub const MAX_OUTBOUND_PEERS: usize = 16;
pub const MAX_INBOUND_PEERS: usize = 64;
pub const MAX_INBOUND_PER_SLASH16: usize = 2;
pub const PEER_BAN_THRESHOLD: u32 = 100;
pub const PEER_BAN_DURATION_SECS: u64 = 86_400; // 24 hours

/// Target bounds for 256-bit difficulty targets (represented as u128 upper bits for ASERT).
/// `INITIAL_TARGET` is calibrated for immediate single-CPU Block 1 launch (~65,536 hashes, ~30-120s),
/// while `MAX_TARGET` is 256x easier so ASERT can smoothly lower difficulty below genesis if hashrate drops.
pub const MAINNET_INITIAL_TARGET: u128 = 0x0000_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF;
pub const MAINNET_MAX_TARGET: u128 = 0x00FF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF;
pub const TESTNET_INITIAL_TARGET: u128 = 0x00FF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF;
pub const TESTNET_MAX_TARGET: u128 = 0x0FFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF;
pub const MIN_TARGET: u128 = 1;
