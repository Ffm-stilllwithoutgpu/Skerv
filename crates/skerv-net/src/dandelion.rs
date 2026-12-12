//! Dandelion++ privacy-preserving transaction propagation:
//! - Stem phase: forwards transaction to a single randomly chosen stem relay with 90% probability.
//! - Embargo timer: 10–30 second randomized failsafe timer; if not observed on fluff before
//!   expiry, automatically promotes to Fluff.
//! - Fluff phase: broadcasts transaction to all peers via gossipsub.

use libp2p::PeerId;
use rand::Rng;
use skerv_core::{Hash, Transaction};
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// Probability (in percent) of continuing in Stem phase rather than transitioning to Fluff.
pub const STEM_PROBABILITY_PERCENT: u8 = 90;
pub const EMBARGO_MIN_SECS: u64 = 10;
pub const EMBARGO_MAX_SECS: u64 = 30;
/// Maximum number of concurrent transactions held in the embargo pool (anti-OOM cap).
pub const MAX_EMBARGO_POOL: usize = 2_048;
/// Maximum total wire bytes held in the embargo pool (32 MiB cap).
pub const MAX_EMBARGO_BYTES: usize = 32 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct StemEntry {
    pub tx: Transaction,
    pub approx_bytes: usize,
    pub embargo_deadline: Instant,
}

#[derive(Clone, Debug)]
pub enum DandelionAction {
    /// Forward transaction privately to a single stem relay peer.
    RelayStem { peer: PeerId, tx: Transaction },
    /// Hold locally originated transaction in the embargo pool while waiting for a PQ outbound peer.
    HoldEmbargo,
    /// Broadcast transaction to the full P2P gossip network.
    BroadcastFluff { tx: Transaction },
}

/// Manages Dandelion++ stem routing and embargo failsafe timers.
pub struct DandelionRouter {
    stem_relay: Option<PeerId>,
    epoch_start: Instant,
    epoch_duration: Duration,
    embargo_pool: HashMap<Hash, StemEntry>,
    embargo_bytes: usize,
}

impl Default for DandelionRouter {
    fn default() -> Self {
        Self::new()
    }
}

impl DandelionRouter {
    pub fn new() -> Self {
        Self {
            stem_relay: None,
            epoch_start: Instant::now(),
            epoch_duration: Duration::from_secs(600), // Rotate stem relay every 10 minutes
            embargo_pool: HashMap::new(),
            embargo_bytes: 0,
        }
    }

    fn insert_embargo(&mut self, txid: Hash, tx: Transaction, embargo_secs: u64, is_local: bool) {
        if self.embargo_pool.contains_key(&txid) {
            return;
        }
        let approx_bytes = tx.stark_proof.len().saturating_add(4_096);
        while (self.embargo_pool.len() >= MAX_EMBARGO_POOL
            || self.embargo_bytes.saturating_add(approx_bytes) > MAX_EMBARGO_BYTES)
            && !self.embargo_pool.is_empty()
        {
            if !is_local {
                return;
            }
            if let Some(oldest) = self
                .embargo_pool
                .iter()
                .min_by_key(|(_, e)| e.embargo_deadline)
                .map(|(k, _)| *k)
            {
                if let Some(rem) = self.embargo_pool.remove(&oldest) {
                    self.embargo_bytes = self.embargo_bytes.saturating_sub(rem.approx_bytes);
                }
            } else {
                break;
            }
        }
        if self.embargo_pool.len() < MAX_EMBARGO_POOL
            && self.embargo_bytes.saturating_add(approx_bytes) <= MAX_EMBARGO_BYTES
        {
            self.embargo_bytes = self.embargo_bytes.saturating_add(approx_bytes);
            self.embargo_pool.insert(
                txid,
                StemEntry {
                    tx,
                    approx_bytes,
                    embargo_deadline: Instant::now() + Duration::from_secs(embargo_secs),
                },
            );
        }
    }

    /// Select or refresh the current epoch's stem relay from available outbound peers.
    pub fn refresh_stem_relay(&mut self, outbound_peers: &[PeerId]) {
        let need_rotate = self.stem_relay.is_none()
            || self.epoch_start.elapsed() >= self.epoch_duration
            || !self
                .stem_relay
                .map(|p| outbound_peers.contains(&p))
                .unwrap_or(false);

        if need_rotate {
            self.epoch_start = Instant::now();
            if outbound_peers.is_empty() {
                self.stem_relay = None;
            } else {
                let mut rng = rand::rng();
                let idx = rng.random_range(0..outbound_peers.len());
                self.stem_relay = Some(outbound_peers[idx]);
            }
        }
    }

    /// Route an incoming or locally created transaction through Dandelion++ without breaking
    /// epoch graph stability when `exclude` matches the active epoch stem relay.
    pub fn route_tx(
        &mut self,
        tx: Transaction,
        is_local: bool,
        all_outbound_peers: &[PeerId],
    ) -> DandelionAction {
        self.route_tx_excluding(tx, is_local, all_outbound_peers, None)
    }

    pub fn route_tx_excluding(
        &mut self,
        tx: Transaction,
        is_local: bool,
        all_outbound_peers: &[PeerId],
        exclude: Option<PeerId>,
    ) -> DandelionAction {
        self.refresh_stem_relay(all_outbound_peers);

        let relay_peer = match self.stem_relay {
            Some(p) if Some(p) != exclude => Some(p),
            _ => all_outbound_peers
                .iter()
                .copied()
                .find(|p| Some(*p) != exclude),
        };
        let Some(relay_peer) = relay_peer else {
            if is_local {
                // Avoid immediate privacy downgrade before PQ outbound peers finish handshake:
                // hold in embargo pool until embargo fires.
                let mut rng = rand::rng();
                let embargo_secs = rng.random_range(EMBARGO_MIN_SECS..=EMBARGO_MAX_SECS);
                let txid = tx.txid();
                self.insert_embargo(txid, tx, embargo_secs, true);
                return DandelionAction::HoldEmbargo;
            }
            return DandelionAction::BroadcastFluff { tx };
        };

        let mut rng = rand::rng();
        let keep_stem = is_local || rng.random_range(0..100) < STEM_PROBABILITY_PERCENT;

        if keep_stem {
            let embargo_secs = rng.random_range(EMBARGO_MIN_SECS..=EMBARGO_MAX_SECS);
            let txid = tx.txid();
            self.insert_embargo(txid, tx.clone(), embargo_secs, is_local);
            DandelionAction::RelayStem {
                peer: relay_peer,
                tx,
            }
        } else {
            DandelionAction::BroadcastFluff { tx }
        }
    }

    /// Cancel embargo timer when a validated transaction is observed on Fluff or mined into a block.
    pub fn mark_fluffed(&mut self, txid: &Hash) {
        if let Some(entry) = self.embargo_pool.remove(txid) {
            self.embargo_bytes = self.embargo_bytes.saturating_sub(entry.approx_bytes);
        }
    }

    /// Remove multiple confirmed or invalidated transaction IDs from the embargo pool.
    pub fn prune_txids(&mut self, txids: &[Hash]) {
        for txid in txids {
            self.mark_fluffed(txid);
        }
    }

    /// Collect any stem transactions whose embargo timers have expired and promote them to Fluff.
    pub fn poll_expired_embargoes(&mut self) -> Vec<Transaction> {
        let now = Instant::now();
        let expired_ids: Vec<Hash> = self
            .embargo_pool
            .iter()
            .filter(|(_, entry)| now >= entry.embargo_deadline)
            .map(|(id, _)| *id)
            .collect();

        let mut fluffed = Vec::with_capacity(expired_ids.len());
        for id in expired_ids {
            if let Some(entry) = self.embargo_pool.remove(&id) {
                self.embargo_bytes = self.embargo_bytes.saturating_sub(entry.approx_bytes);
                fluffed.push(entry.tx);
            }
        }
        fluffed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use skerv_core::{RemovalRecordData, StealthOutputData, TxInputData, ZkDigest};

    fn dummy_tx(seed: u8) -> Transaction {
        let empty_out = StealthOutputData {
            commitment: ZkDigest([seed as u64; 5]),
            view_tag: seed,
            kem_ciphertext: vec![],
            aead_nonce: [0u8; 24],
            encrypted_note: vec![],
        };
        let empty_in = TxInputData {
            removal_record: RemovalRecordData {
                nullifier_commitment: ZkDigest::ZERO,
            },
        };
        Transaction {
            version: 1,
            anchor_root: ZkDigest::ZERO,
            anchor_height: 0,
            inputs: [empty_in.clone(), empty_in],
            outputs: [empty_out.clone(), empty_out],
            fee: 50_000,
            stark_proof: vec![],
        }
    }

    #[test]
    fn test_dandelion_stem_and_fluff_distribution() {
        let mut router = DandelionRouter::new();
        let peers = vec![PeerId::random(), PeerId::random(), PeerId::random()];

        // Local tx always enters Stem when peers exist
        let act = router.route_tx(dummy_tx(1), true, &peers);
        assert!(matches!(act, DandelionAction::RelayStem { .. }));

        // Over 200 relayed txs, ~90% stem and ~10% fluff
        let mut stem_count = 0usize;
        let mut fluff_count = 0usize;
        for i in 0..200u8 {
            match router.route_tx(dummy_tx(i.wrapping_add(2)), false, &peers) {
                DandelionAction::RelayStem { .. } => stem_count += 1,
                DandelionAction::BroadcastFluff { .. } => fluff_count += 1,
                DandelionAction::HoldEmbargo => {}
            }
        }
        assert!(stem_count > 140, "expected majority stem, got {stem_count}");
        assert!(fluff_count > 2, "expected some fluff, got {fluff_count}");
    }
}
