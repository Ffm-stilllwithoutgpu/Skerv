//! Deterministic monetary policy, uniform dynamic fee calculation,
//! and 100-slot FIFO fee smoothing ring buffer.

use crate::constants::{
    EXACT_MAX_SUPPLY, FEE_FLOOR, FEE_SMOOTHING_WINDOW, HALVING_INTERVAL, INITIAL_BLOCK_SUBSIDY,
    TARGET_BLOCK_SIZE,
};
use serde::{Deserialize, Serialize};

/// Exact block subsidy at `height` using pure `u64` integer right-shifts.
/// - Height 0 (Genesis): 0 SKRV (0% pre-mine).
/// - Height 1 ..= 1,050,000: 10.00000000 SKRV.
/// - Halves every 1,050,000 blocks for 30 active eras (~119.78 years).
pub fn block_subsidy(height: u64) -> u64 {
    if height == 0 {
        return 0;
    }
    let era = (height - 1) / HALVING_INTERVAL;
    if era >= 64 {
        return 0;
    }
    INITIAL_BLOCK_SUBSIDY >> era
}

/// Compute the exact cumulative supply across all emission eras using `u64` arithmetic.
/// Equals `2,099,999,986,350,000` atomic units (`20,999,999.86350000 SKRV`).
pub fn exact_total_supply() -> u64 {
    let mut total: u64 = 0;
    let mut era: u64 = 0;
    loop {
        let subsidy = if era >= 64 {
            0
        } else {
            INITIAL_BLOCK_SUBSIDY >> era
        };
        if subsidy == 0 {
            break;
        }
        total = total
            .checked_add(
                subsidy
                    .checked_mul(HALVING_INTERVAL)
                    .expect("supply overflow"),
            )
            .expect("supply overflow");
        era += 1;
    }
    total
}

/// Compute the next block's mandatory uniform transaction fee (pure integer math).
///
/// - Target block size: 2 MiB (max 4 MiB).
/// - Adjusts up to +/- 12.5% (`1/8`) per block proportionally to size deviation.
/// - Never drops below `FEE_FLOOR` (`1,000` atomic units = `0.00001 SKRV`).
pub fn compute_next_uniform_fee(prev_fee: u64, prev_block_size: usize) -> u64 {
    let base = prev_fee.max(FEE_FLOOR) as u128;
    let target = TARGET_BLOCK_SIZE as u128;
    let size = prev_block_size as u128;

    let next = if size > target {
        let excess = (size - target).min(target); // cap deviation at +100% (4 MiB)
        // delta = base * excess / target / 8 (at most +12.5%)
        let delta = (base * excess) / (target * 8);
        let delta = delta.max(1);
        base.saturating_add(delta)
    } else if size < target {
        let deficit = target - size;
        // delta = base * deficit / target / 8 (at most -12.5%)
        let delta = (base * deficit) / (target * 8);
        base.saturating_sub(delta)
    } else {
        base
    };

    // Never drop below FEE_FLOOR, and cap extreme congestion spikes below EXACT_MAX_SUPPLY / 1000
    // so transactions remain provable and within u64 range bounds forever.
    let max_fee = EXACT_MAX_SUPPLY / 1_000;
    (next.min(max_fee as u128) as u64).max(FEE_FLOOR)
}

/// 100-slot FIFO Ring Buffer for fee smoothing.
///
/// Fees collected in block `H` are NOT paid to the miner of block `H`.
/// Instead:
/// 1. Block `H` receives the mature payout at the head of the ring (`slots[0]`).
/// 2. The buffer shifts forward by one slot.
/// 3. Block `H`'s total fees `F` are split into `100` shares (`F / 100`) added to
///    blocks `H+1 ..= H+100`, with remainder `F % 100` added to `H+1` (index 0).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeeRingBuffer {
    slots: Vec<u64>,
}

impl Default for FeeRingBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl FeeRingBuffer {
    pub fn new() -> Self {
        Self {
            slots: vec![0u64; FEE_SMOOTHING_WINDOW],
        }
    }

    /// Peek at the fee payout that the next block will receive.
    pub fn next_block_payout(&self) -> u64 {
        self.slots.first().copied().unwrap_or(0)
    }

    /// Total fees currently queued across all 100 future slots (overflow-safe).
    pub fn total_queued(&self) -> u64 {
        self.slots
            .iter()
            .copied()
            .fold(0u64, u64::saturating_add)
    }

    /// Advance the ring buffer by one block:
    /// returns the mature fee payout for block `H` and distributes `collected_fees`
    /// into blocks `H+1 ..= H+100` (with remainder into `H+1`).
    pub fn advance(&mut self, collected_fees: u64) -> u64 {
        if self.slots.len() != FEE_SMOOTHING_WINDOW {
            self.slots.resize(FEE_SMOOTHING_WINDOW, 0);
        }
        let payout = self.slots[0];
        // Shift left by 1 slot
        self.slots.rotate_left(1);
        self.slots[FEE_SMOOTHING_WINDOW - 1] = 0;

        if collected_fees > 0 {
            let n = FEE_SMOOTHING_WINDOW as u64;
            let share = collected_fees / n;
            let remainder = collected_fees % n;

            for slot in &mut self.slots {
                *slot = slot.saturating_add(share);
            }
            // Remainder goes strictly to H+1 (new index 0), never to H.
            self.slots[0] = self.slots[0].saturating_add(remainder);
        }

        payout
    }

    /// Inspect raw slots (useful for serialization/auditing).
    pub fn slots(&self) -> &[u64] {
        &self.slots
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::{ACTIVE_EMISSION_ERAS, EXACT_MAX_SUPPLY, MAX_BLOCK_SIZE};

    #[test]
    fn test_exact_21m_integer_supply() {
        assert_eq!(block_subsidy(0), 0);
        assert_eq!(block_subsidy(1), INITIAL_BLOCK_SUBSIDY);
        assert_eq!(block_subsidy(HALVING_INTERVAL), INITIAL_BLOCK_SUBSIDY);
        assert_eq!(block_subsidy(HALVING_INTERVAL + 1), INITIAL_BLOCK_SUBSIDY >> 1);
        assert_eq!(exact_total_supply(), EXACT_MAX_SUPPLY);
        assert_eq!(exact_total_supply(), 2_099_999_986_350_000);

        // Verify exactly 30 active eras
        let mut active = 0u64;
        for era in 0..64 {
            if (INITIAL_BLOCK_SUBSIDY >> era) > 0 {
                active += 1;
            }
        }
        assert_eq!(active, ACTIVE_EMISSION_ERAS);
        assert_eq!(block_subsidy(ACTIVE_EMISSION_ERAS * HALVING_INTERVAL + 1), 0);
    }

    #[test]
    fn test_uniform_dynamic_fee_bounds() {
        // Empty block never goes below fee floor
        assert_eq!(compute_next_uniform_fee(FEE_FLOOR, 0), FEE_FLOOR);
        // Full 4 MiB block at FEE_FLOOR (1,000) increases by 12.5% -> 1,125
        assert_eq!(
            compute_next_uniform_fee(FEE_FLOOR, MAX_BLOCK_SIZE),
            FEE_FLOOR + FEE_FLOOR / 8
        );
        // Full 4 MiB block increases by exactly 12.5%
        assert_eq!(
            compute_next_uniform_fee(80_000, MAX_BLOCK_SIZE),
            90_000
        );
        // Target 2 MiB block keeps fee unchanged
        assert_eq!(
            compute_next_uniform_fee(80_000, TARGET_BLOCK_SIZE),
            80_000
        );
        // Empty block decreases by 12.5% down to floor
        assert_eq!(compute_next_uniform_fee(80_000, 0), 70_000);
    }

    #[test]
    fn test_fifo_fee_ring_buffer_conservation() {
        let mut ring = FeeRingBuffer::new();
        // Block 1 collects 123,456 atomic units; block 1 miner receives 0 of it.
        let p1 = ring.advance(123_456);
        assert_eq!(p1, 0);
        assert_eq!(ring.total_queued(), 123_456);
        // Block 2 gets share (1234) + remainder (56) = 1290
        let p2 = ring.advance(0);
        assert_eq!(p2, 1290);

        let mut paid = p1 + p2;
        for _ in 0..99 {
            paid += ring.advance(0);
        }
        assert_eq!(paid, 123_456);
        assert_eq!(ring.total_queued(), 0);
    }
}
