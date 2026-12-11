//! Genesis block construction (Height 0, 0 SKRV reward).

use crate::asert::target_to_work;
use crate::constants::FEE_FLOOR;
use crate::types::{Block, BlockHeader, CoinbaseTx, Hash, Network, U256};

/// Launch date commitment embedded in the genesis coinbase.
pub const MAINNET_GENESIS_MESSAGE: &[u8] =
    b"SKERV MAINNET GENESIS - 2026-12-11";
pub const TESTNET_GENESIS_MESSAGE: &[u8] =
    b"SKERV TESTNET GENESIS - 2026-12-11";

pub const MAINNET_GENESIS_TIMESTAMP: i64 = 1_796_980_800; // 2026-12-11 09:20:00 UTC
pub const TESTNET_GENESIS_TIMESTAMP: i64 = 1_796_980_800;

/// Precomputed Depth-40 empty Eidos Merkle root (`EmptySubtreeRoots::empty_hashes(40)[0]` in little-endian bytes).
const EMPTY_AOCL_DEPTH40_ROOT: [u8; 32] = [
    0x6d, 0xba, 0x39, 0x51, 0xae, 0xb3, 0x43, 0x27,
    0x40, 0x5c, 0x0b, 0x0c, 0x0d, 0x5b, 0x7c, 0x66,
    0xe5, 0xca, 0x68, 0x5b, 0x71, 0x48, 0x50, 0x67,
    0xcb, 0xe7, 0xf2, 0x73, 0x83, 0xe1, 0xc9, 0x41,
];

/// Compute the canonical empty `MutatorSet::new().root()` matching Height 0 state.
pub fn empty_mutator_set_root() -> Hash {
    let mut nf_hasher = blake3::Hasher::new();
    nf_hasher.update(b"SKERV_NULLIFIER_STATE_V4");
    nf_hasher.update(&0u64.to_le_bytes());
    nf_hasher.update(&[0u8; 32]);
    let nf_digest = nf_hasher.finalize();

    let mut ms_hasher = blake3::Hasher::new();
    ms_hasher.update(b"SKERV_MUTATOR_SET_ROOT_V3");
    ms_hasher.update(&EMPTY_AOCL_DEPTH40_ROOT);
    ms_hasher.update(nf_digest.as_bytes());
    Hash(*ms_hasher.finalize().as_bytes())
}

/// Construct the canonical Genesis block for the chosen network.
pub fn genesis_block(network: Network) -> Block {
    let (timestamp, msg) = match network {
        Network::Mainnet => (MAINNET_GENESIS_TIMESTAMP, MAINNET_GENESIS_MESSAGE),
        Network::Testnet => (TESTNET_GENESIS_TIMESTAMP, TESTNET_GENESIS_MESSAGE),
    };

    let coinbase = CoinbaseTx {
        height: 0,
        reward: 0,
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
        mutator_set_root: empty_mutator_set_root(),
        cumulative_work: U256::from_u128(target_to_work(target)),
        nonce: 0,
    };

    Block {
        header,
        coinbase,
        transactions: Vec::new(),
    }
}
