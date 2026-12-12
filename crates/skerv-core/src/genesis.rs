//! Genesis block construction (Height 0, 0 SKRV reward).

use crate::asert::target_to_work;
use crate::constants::FEE_FLOOR;
use crate::types::{Block, BlockHeader, CoinbaseTx, Hash, Network, ZkDigest, U256};

/// Launch date commitment embedded in the genesis coinbase.
pub const MAINNET_GENESIS_MESSAGE: &[u8] =
    b"SKERV MAINNET GENESIS - 2026-12-11";
pub const TESTNET_GENESIS_MESSAGE: &[u8] =
    b"SKERV TESTNET GENESIS - 2026-12-11";

pub const MAINNET_GENESIS_TIMESTAMP: i64 = 1_796_980_800; // 2026-12-11 09:20:00 UTC
pub const TESTNET_GENESIS_TIMESTAMP: i64 = 1_796_980_800;

/// Precomputed Depth-31 empty Tip5 Merkle root (31 iterations of `Tip5::hash_pair(h, h)` from `Digest::default()`).
const EMPTY_AOCL_DEPTH31_ROOT: ZkDigest = ZkDigest([
    0xb315_5969_1fac_2fd9,
    0xb61d_eeb5_9878_4112,
    0x3b31_8f53_3afe_28ba,
    0x854a_d6b1_7d7d_0a0e,
    0xff27_fc69_7803_110f,
]);

/// Compute the canonical empty `MutatorSet::new().root()` matching Height 0 state.
pub fn empty_mutator_set_root() -> Hash {
    let mut nf_hasher = blake3::Hasher::new();
    nf_hasher.update(b"SKERV_NULLIFIER_STATE_V4");
    nf_hasher.update(&0u64.to_le_bytes());
    nf_hasher.update(&[0u8; 32]);
    let nf_digest = nf_hasher.finalize();

    let mut ms_hasher = blake3::Hasher::new();
    ms_hasher.update(b"SKERV_MUTATOR_SET_ROOT_V4");
    ms_hasher.update(&EMPTY_AOCL_DEPTH31_ROOT.to_bytes());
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
        owner_pk: ZkDigest::ZERO,
        randomness: ZkDigest::ZERO,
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
        witness_merkle_root: Hash::ZERO,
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
