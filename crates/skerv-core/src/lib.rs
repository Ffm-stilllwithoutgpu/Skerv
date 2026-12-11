//! Core consensus constants, monetary engine, integer Absolute ASERT,
//! 100-slot FIFO fee buffer, genesis block, and block/transaction primitives.

pub mod asert;
pub mod constants;
pub mod genesis;
pub mod monetary;
pub mod types;

pub use asert::{compute_next_target, median_time_past, target_to_work, validate_timestamp, AsertAnchor};
pub use constants::*;
pub use genesis::genesis_block;
pub use monetary::{block_subsidy, compute_next_uniform_fee, exact_total_supply, FeeRingBuffer};
pub use types::{
    Block, BlockHeader, CoinbaseTx, Hash, Network, NodeMode, RemovalRecordData,
    StealthOutputData, Transaction, TxInputData, ZkDigest, U256,
};
