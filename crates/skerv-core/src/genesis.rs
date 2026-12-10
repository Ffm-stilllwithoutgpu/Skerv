//! Genesis block construction (Height 0, 0 SKRV reward, 0% pre-mine).

use crate::asert::target_to_work;
use crate::constants::FEE_FLOOR;
use crate::types::{Block, BlockHeader, CoinbaseTx, Hash, Network, U256};

/// Genesis headline commitment proving no secret pre-mine prior to launch date.
pub const MAINNET_GENESIS_MESSAGE: &[u8] =
    b"SKERV MAINNET GENESIS - 2026-12-10 - Zero pre-mine, post-quantum pure PoW";
pub const TESTNET_GENESIS_MESSAGE: &[u8] =
    b"SKERV TESTNET GENESIS - 2026-12-10 - Integration & audit network";

pub const MAINNET_GENESIS_TIMESTAMP: i64 = 1_796_932_800; // 2026-12-10 20:00:00 UTC
pub const TESTNET_GENESIS_TIMESTAMP: i64 = 1_796_932_800;

/// Construct the canonical Genesis block for the chosen network.
pub fn genesis_block(network: Network) -> Block {
    let (timestamp, msg) = match network {
        Network::Mainnet => (MAINNET_GENESIS_TIMESTAMP, MAINNET_GENESIS_MESSAGE),
        Network::Testnet => (TESTNET_GENESIS_TIMESTAMP, TESTNET_GENESIS_MESSAGE),
    };

    let coinbase = CoinbaseTx {
        height: 0,
        reward: 0, // Strict 0 SKRV genesis reward (0% pre-mine)
        output: None,
        owner_pk: Hash::ZERO,
        randomness: [0u8; 32],
        extra_data: msg.to_vec(),
    };

    let tx_merkle_root = Block::compute_tx_merkle_root(&coinbase, &[]);
    let target = network.initial_target();
    let header = BlockHeader {
        version: 1,
        height: 0,
        prev_hash: Hash::ZERO,
        timestamp,
        target,
        uniform_fee: FEE_FLOOR,
        tx_merkle_root,
        mutator_set_root: Hash::blake3_domain(b"SKERV_EMPTY_MUTATOR_SET_V1", &[]),
        cumulative_work: U256::from_u128(target_to_work(target)),
        nonce: 0,
    };

    Block {
        header,
        coinbase,
        transactions: Vec::new(),
    }
}
