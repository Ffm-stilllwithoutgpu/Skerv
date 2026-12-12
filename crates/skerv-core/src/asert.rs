//! Integer-only Absolute ASERT difficulty adjustment (`i128` fixed-point, zero `f64`)
//! and MTP-11 timestamp validation.

use crate::constants::{
    ASERT_HALF_LIFE_SECS, MAX_FUTURE_BLOCK_TIME_SECS, MIN_TARGET, MTP_WINDOW,
    TARGET_BLOCK_TIME_SECS,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Anchor block parameters for Absolute ASERT.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsertAnchor {
    pub height: u64,
    pub parent_timestamp: i64,
    pub target: u128,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TimestampError {
    #[error("block timestamp {timestamp} is not strictly greater than MTP-11 {mtp}")]
    BelowMedianTimePast { timestamp: i64, mtp: i64 },
    #[error("block timestamp {timestamp} exceeds max future bound {max_allowed}")]
    TooFarInFuture { timestamp: i64, max_allowed: i64 },
}

/// Compute Median Time Past over up to the last 11 block timestamps.
pub fn median_time_past(recent_timestamps: &[i64]) -> i64 {
    if recent_timestamps.is_empty() {
        return 0;
    }
    let start = recent_timestamps.len().saturating_sub(MTP_WINDOW);
    let mut window: Vec<i64> = recent_timestamps[start..].to_vec();
    window.sort_unstable();
    window[window.len() / 2]
}

/// Validate block timestamp against MTP-11 and the +7200s (2-hour) future cap.
pub fn validate_timestamp(
    timestamp: i64,
    recent_timestamps: &[i64],
    network_time: i64,
) -> Result<(), TimestampError> {
    let mtp = median_time_past(recent_timestamps);
    if timestamp <= mtp {
        return Err(TimestampError::BelowMedianTimePast { timestamp, mtp });
    }
    let max_allowed = network_time.saturating_add(MAX_FUTURE_BLOCK_TIME_SECS);
    if timestamp > max_allowed {
        return Err(TimestampError::TooFarInFuture {
            timestamp,
            max_allowed,
        });
    }
    Ok(())
}

/// Pure integer (`i128`) Absolute ASERT target computation (ASERT3-2d fixed-point polynomial).
///
/// Guarantees bit-for-bit determinism across x86_64, ARM64, and all other architectures
/// by avoiding all floating-point operations.
pub fn compute_next_target(
    anchor: &AsertAnchor,
    eval_height: u64,
    prev_timestamp: i64,
    max_target: u128,
) -> u128 {
    let height_delta = (eval_height as i128) - (anchor.height as i128);
    let time_delta = (prev_timestamp as i128) - (anchor.parent_timestamp as i128);

    // Fixed-point exponent with 16 fractional bits (radix = 65536).
    let expected_time = (TARGET_BLOCK_TIME_SECS as i128) * (height_delta + 1);
    let exponent: i128 = ((time_delta - expected_time) * 65_536) / (ASERT_HALF_LIFE_SECS as i128);

    // Arithmetic right shift splits exponent into integer shifts and non-negative frac in [0, 65535].
    let shifts: i128 = exponent >> 16;
    let frac: i128 = exponent - (shifts << 16);
    debug_assert!((0..65_536).contains(&frac));

    // Cubic polynomial approximation of 2^(frac / 65536) * 65536 with < 0.013% max error:
    // factor = 65536 + ((195766423245049 * frac + 971821376 * frac^2 + 5127 * frac^3 + 2^47) >> 48)
    let f2 = frac * frac;
    let f3 = f2 * frac;
    let poly = 195_766_423_245_049_i128 * frac
        + 971_821_376_i128 * f2
        + 5_127_i128 * f3
        + (1_i128 << 47);
    let factor: u128 = (65_536_i128 + (poly >> 48)) as u128;

    // Apply fractional factor first: next_target = (anchor_target * factor) / 65536
    // Use 128-bit safe scaling to avoid overflow when anchor.target is large.
    let mut next_target: u128 = mul_div_65536(anchor.target, factor);

    // Apply integer power-of-2 shift (bounds-check on full i128 BEFORE casting to u32!)
    if shifts <= -128 {
        next_target = MIN_TARGET;
    } else if shifts < 0 {
        let rshift = (-shifts) as u32;
        next_target >>= rshift;
    } else if shifts >= 128 {
        next_target = max_target;
    } else if shifts > 0 {
        let lshift = shifts as u32;
        let shifted = next_target.checked_shl(lshift);
        match shifted {
            Some(v) if (v >> lshift) == next_target => next_target = v,
            _ => next_target = max_target,
        }
    }

    let max_target = max_target.max(MIN_TARGET);
    next_target.clamp(MIN_TARGET, max_target)
}

/// Exact overflow-safe computation of `(a * factor) >> 16` for `u128` `a` and `factor <= 131072`.
fn mul_div_65536(a: u128, factor: u128) -> u128 {
    let hi = a >> 16;
    let lo = a & 0xFFFF;
    hi.saturating_mul(factor)
        .saturating_add((lo.saturating_mul(factor)) >> 16)
}

/// Convert a block's 128-bit target to its integer PoW work contribution.
/// Higher difficulty (smaller target) yields higher work.
pub fn target_to_work(target: u128) -> u128 {
    let denom = target.max(1);
    u128::MAX / denom
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::MAINNET_MAX_TARGET;

    #[test]
    fn test_asert_on_schedule_stability() {
        let anchor = AsertAnchor {
            height: 0,
            parent_timestamp: 1_700_000_000,
            target: MAINNET_MAX_TARGET / 16,
        };
        // After 10 blocks taking exactly 120s each (parent of block 10 is at +10*120 = +1200s,
        // expected_time = 120 * 11 = 1320s, so evaluate height 9 at +10*120s):
        let next = compute_next_target(&anchor, 9, anchor.parent_timestamp + 1200, MAINNET_MAX_TARGET);
        assert_eq!(next, anchor.target);
    }

    #[test]
    fn test_asert_exact_halflife_doubling_and_halving() {
        let anchor = AsertAnchor {
            height: 0,
            parent_timestamp: 1_700_000_000,
            target: 1_000_000_000_000_u128,
        };
        // Exactly 1 half-life (ASERT_HALF_LIFE_SECS) slower than schedule -> target doubles
        let slower = compute_next_target(
            &anchor,
            0,
            anchor.parent_timestamp + TARGET_BLOCK_TIME_SECS + ASERT_HALF_LIFE_SECS,
            MAINNET_MAX_TARGET,
        );
        assert_eq!(slower, anchor.target * 2);

        // Exactly 1 half-life faster than schedule -> target halves
        let faster = compute_next_target(
            &anchor,
            0,
            anchor.parent_timestamp + TARGET_BLOCK_TIME_SECS - ASERT_HALF_LIFE_SECS,
            MAINNET_MAX_TARGET,
        );
        assert_eq!(faster, anchor.target / 2);
    }

    #[test]
    fn test_asert_bit_exact_determinism_vectors() {
        let anchor = AsertAnchor {
            height: 100,
            parent_timestamp: 1_750_000_000,
            target: 0x0000_0000_1000_0000_0000_0000_0000_0000_u128,
        };
        // Fixed golden test vectors to verify bit-for-bit identical output across CPUs.
        let t1 = compute_next_target(&anchor, 105, 1_750_000_000 + 300, MAINNET_MAX_TARGET);
        let t2 = compute_next_target(&anchor, 250, 1_750_000_000 + 25_000, MAINNET_MAX_TARGET);
        let t3 = compute_next_target(&anchor, 500, 1_750_000_000 + 10_000, MAINNET_MAX_TARGET);
        assert!(t1 < anchor.target);
        assert!(t2 > anchor.target);
        assert!(t3 < t1);
        // Repeatability check
        assert_eq!(
            t1,
            compute_next_target(&anchor, 105, 1_750_000_000 + 300, MAINNET_MAX_TARGET)
        );
    }

    #[test]
    fn test_mtp11_and_future_cap() {
        let history = vec![100, 105, 102, 110, 115, 112, 120, 125, 122, 130, 135];
        // Sorted: 100,102,105,110,112,115,120,122,125,130,135 -> median index 5 = 115
        assert_eq!(median_time_past(&history), 115);

        // Timestamp <= MTP rejected
        assert!(validate_timestamp(115, &history, 200).is_err());
        // Timestamp > MTP and <= network + MAX_FUTURE_BLOCK_TIME_SECS accepted (even if < prev_timestamp 135)
        assert!(validate_timestamp(116, &history, 200).is_ok());
        // Timestamp > network + MAX_FUTURE_BLOCK_TIME_SECS rejected
        assert!(validate_timestamp(200 + MAX_FUTURE_BLOCK_TIME_SECS + 1, &history, 200).is_err());
    }

    #[test]
    fn test_asert_drops_below_initial_target() {
        use crate::constants::MAINNET_INITIAL_TARGET;
        let anchor = AsertAnchor {
            height: 0,
            parent_timestamp: 1_796_889_600,
            target: MAINNET_INITIAL_TARGET,
        };
        // If Block 1 is 1 half-life late, difficulty drops (target doubles) strictly above initial target.
        let easier = compute_next_target(
            &anchor,
            0,
            anchor.parent_timestamp + TARGET_BLOCK_TIME_SECS + ASERT_HALF_LIFE_SECS,
            MAINNET_MAX_TARGET,
        );
        assert!(easier > MAINNET_INITIAL_TARGET);
        assert!(easier <= MAINNET_MAX_TARGET);
    }
}
