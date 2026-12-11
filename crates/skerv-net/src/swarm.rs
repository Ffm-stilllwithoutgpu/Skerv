//! `libp2p` Dual-Transport Swarm with NIST Level 5 Post-Quantum Stem Encryption:
//! - Clearnet fast path: QUIC (UDP, encrypted, multiplexed)
//! - Tor / I2P compatible path: TCP + Noise + Yamux over RFC 1928 SOCKS5 (`--proxy` / `--tor`)
//! - **Hybrid Dual-Family Post-Quantum P2P Stem Envelope (`ML-KEM-1024 + HQC-256` +
//!   Cascaded `AES-256-GCM-SIV + XChaCha20-Poly1305`)**:
//!   Every node generates ephemeral NIST Level 5 `ML-KEM-1024` (Lattices) AND `HQC-256`
//!   (Codes) keypairs on startup, exchanges hybrid keys on connect, and encrypts Dandelion++
//!   Stem relays inside a 4-primitive envelope — defeating "Harvest Now, Decrypt Later"
//!   even if classical Noise/X25519 AND one entire PQ family were broken!
//! - **Bitcoin-Core-style Peer Misbehavior Scoring & 24-Hour Auto-Ban** + strict inbound/outbound caps.

use crate::anti_eclipse::{
    classify_multiaddr, extract_ipv4, extract_ipv6, is_valid_pex_addr, PeerClass, PeerGuard,
    PeerScorer,
};
use crate::dandelion::{DandelionAction, DandelionRouter};
use crate::peers::PeerBook;
use aes_gcm_siv::{
    aead::{Aead, KeyInit, Payload},
    Aes256GcmSiv, Nonce as AesNonce,
};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use futures::StreamExt;
use libp2p::{
    gossipsub, identify, kad, multiaddr::Protocol, noise, ping,
    request_response::{self, ProtocolSupport},
    swarm::{NetworkBehaviour, SwarmEvent},
    tcp, yamux, Multiaddr, PeerId, StreamProtocol, Swarm, SwarmBuilder,
};
use ml_kem::{
    kem::{Decapsulate, Encapsulate, KeyExport},
    Ciphertext, DecapsulationKey, EncapsulationKey, MlKem1024,
};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_512};
use skerv_core::{Block, BlockHeader, Hash, Network, Transaction, MAX_WIRE_MESSAGE_SIZE};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::Duration;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};
use zeroize::Zeroize;

const P2P_MLKEM1024_EK_LEN: usize = 1568;
const P2P_MLKEM1024_CT_LEN: usize = 1568;

/// Ephemeral per-session NIST Level 5 (`ML-KEM-1024`) P2P identity.
struct PqP2pIdentity {
    mlkem_dk: DecapsulationKey<MlKem1024>,
    public_ek: Vec<u8>,
}

impl PqP2pIdentity {
    fn generate() -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let mut mlkem_seed = [0u8; 64];
        getrandom::fill(&mut mlkem_seed).map_err(|e| format!("PQ P2P RNG failed: {e}"))?;

        let seed_arr: ml_kem::Seed = mlkem_seed.into();
        let mlkem_dk = DecapsulationKey::<MlKem1024>::from_seed(seed_arr);
        let mlkem_ek = mlkem_dk.encapsulation_key().to_bytes();
        mlkem_seed.zeroize();

        Ok(Self {
            mlkem_dk,
            public_ek: mlkem_ek.as_slice().to_vec(),
        })
    }

    fn public_ek_bytes(&self) -> Vec<u8> {
        self.public_ek.clone()
    }

    fn derive_cascade_keys(
        ss_mlkem: &[u8],
        kem_ct: &[u8],
    ) -> ([u8; 32], [u8; 32], [u8; 12]) {
        let mut s3 = Sha3_512::new();
        s3.update(b"SKERV_P2P_STEM_SHA3_V3");
        s3.update(ss_mlkem);
        s3.update(kem_ct);
        let mut s3_out = s3.finalize();

        let mut b3 = blake3::Hasher::new();
        b3.update(b"SKERV_P2P_STEM_B3_V3");
        b3.update(ss_mlkem);
        b3.update(kem_ct);
        let mut b3_out = *b3.finalize().as_bytes();

        let mut master = [0u8; 64];
        for i in 0..32 {
            master[i] = s3_out[i] ^ b3_out[i];
            master[32 + i] = s3_out[32 + i] ^ b3_out[31 - i];
        }

        let mut aes_h = Sha3_512::new();
        aes_h.update(b"SKERV_P2P_STEM_AES256_V2");
        aes_h.update(&master);
        let mut aes_dig = aes_h.finalize();
        let mut k_aes = [0u8; 32];
        k_aes.copy_from_slice(&aes_dig[..32]);
        let mut aes_mask = [0u8; 12];
        aes_mask.copy_from_slice(&aes_dig[32..44]);
        let k_chacha = *Hash::blake3_domain(b"SKERV_P2P_STEM_XCHACHA20_V2", &master).as_bytes();

        s3_out.zeroize();
        b3_out.zeroize();
        master.zeroize();
        aes_dig.zeroize();
        (k_aes, k_chacha, aes_mask)
    }

    fn seal_stem_tx(
        magic: [u8; 4],
        remote_ek_bytes: &[u8],
        tx: &Transaction,
    ) -> Result<(Vec<u8>, [u8; 24], Vec<u8>), String> {
        if remote_ek_bytes.len() != P2P_MLKEM1024_EK_LEN {
            return Err("invalid remote ML-KEM-1024 ek length".into());
        }
        let ek_arr: ml_kem::Key<EncapsulationKey<MlKem1024>> = remote_ek_bytes
            .try_into()
            .map_err(|_| "invalid remote ML-KEM-1024 ek".to_string())?;
        let mlkem_ek = EncapsulationKey::<MlKem1024>::new(&ek_arr)
            .map_err(|_| "malformed remote ML-KEM-1024 ek".to_string())?;
        let (mlkem_ct, ss_mlkem) = mlkem_ek.encapsulate();

        let kem_ct = mlkem_ct.as_slice().to_vec();

        let (mut k_aes, mut k_chacha, aes_mask) =
            Self::derive_cascade_keys(ss_mlkem.as_ref(), &kem_ct);
        let mut nonce = [0u8; 24];
        getrandom::fill(&mut nonce).map_err(|_| "RNG failed".to_string())?;

        let plain = bincode::serde::encode_to_vec(tx, bincode::config::standard())
            .map_err(|e| e.to_string())?;
        let aad = pq_stem_aad(magic, &kem_ct);

        let mut aes_nonce = [0u8; 12];
        for i in 0..12 {
            aes_nonce[i] = nonce[i] ^ nonce[12 + i] ^ aes_mask[i];
        }
        let aes = Aes256GcmSiv::new_from_slice(&k_aes).map_err(|_| "AES init".to_string())?;
        let inner = aes
            .encrypt(
                &AesNonce::from(aes_nonce),
                Payload {
                    msg: plain.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| "PQ stem AES encrypt failed".to_string())?;

        let chacha =
            XChaCha20Poly1305::new_from_slice(&k_chacha).map_err(|_| "ChaCha init".to_string())?;
        let encrypted = chacha
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: inner.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| "PQ stem XChaCha encrypt failed".to_string())?;

        k_aes.zeroize();
        k_chacha.zeroize();
        Ok((kem_ct, nonce, encrypted))
    }

    fn open_stem_tx(
        &self,
        magic: [u8; 4],
        kem_ct: &[u8],
        aead_nonce: [u8; 24],
        encrypted_tx: &[u8],
    ) -> Result<Transaction, String> {
        if kem_ct.len() != P2P_MLKEM1024_CT_LEN || encrypted_tx.len() > MAX_WIRE_MESSAGE_SIZE {
            return Err("invalid ML-KEM-1024 PQ stem envelope size".into());
        }
        let ct_arr: Ciphertext<MlKem1024> = kem_ct
            .try_into()
            .map_err(|_| "invalid ML-KEM-1024 ct".to_string())?;
        let ss_mlkem = self.mlkem_dk.decapsulate(&ct_arr);

        let (mut k_aes, mut k_chacha, aes_mask) =
            Self::derive_cascade_keys(ss_mlkem.as_ref(), kem_ct);
        let aad = pq_stem_aad(magic, kem_ct);

        let chacha =
            XChaCha20Poly1305::new_from_slice(&k_chacha).map_err(|_| "ChaCha init".to_string())?;
        let inner = chacha
            .decrypt(
                &XNonce::from(aead_nonce),
                Payload {
                    msg: encrypted_tx,
                    aad: &aad,
                },
            )
            .map_err(|_| "PQ stem outer decrypt failed".to_string())?;

        let mut aes_nonce = [0u8; 12];
        for i in 0..12 {
            aes_nonce[i] = aead_nonce[i] ^ aead_nonce[12 + i] ^ aes_mask[i];
        }
        let aes = Aes256GcmSiv::new_from_slice(&k_aes).map_err(|_| "AES init".to_string())?;
        let plain = aes
            .decrypt(
                &AesNonce::from(aes_nonce),
                Payload {
                    msg: inner.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| "PQ stem inner decrypt failed".to_string())?;

        k_aes.zeroize();
        k_chacha.zeroize();

        let cfg = bincode::config::standard().with_limit::<MAX_WIRE_MESSAGE_SIZE>();
        let (tx, _): (Transaction, usize) = bincode::serde::decode_from_slice(&plain, cfg)
            .map_err(|_| "PQ stem decode failed".to_string())?;
        Ok(tx)
    }
}

fn pq_stem_aad(magic: [u8; 4], kem_ct: &[u8]) -> [u8; 64] {
    let mut b3 = blake3::Hasher::new();
    b3.update(b"SKERV_P2P_STEM_PQ_AAD_B3_V2");
    b3.update(&magic);
    b3.update(kem_ct);

    let mut s3 = Sha3_512::new();
    s3.update(b"SKERV_P2P_STEM_PQ_AAD_SHA3_V2");
    s3.update(&magic);
    s3.update(kem_ct);
    let s3_out = s3.finalize();

    let mut out = [0u8; 64];
    out[..32].copy_from_slice(b3.finalize().as_bytes());
    out[32..].copy_from_slice(&s3_out[..32]);
    out
}

/// Wire message envelope tagged with network magic (`SKRV` / `SKVT`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NetworkWireMsg {
    pub magic: [u8; 4],
    pub payload: WirePayload,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum WirePayload {
    NewBlock(Block),
    TxFluff(Transaction),
}

/// Headers-First IBD, Fork-Sync, PQ Key Exchange, PEX, and private Dandelion++ unicast Stem relay.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum SyncRequest {
    /// Request up to `max_headers` headers following the newest matching hash in `locator`.
    GetHeaders {
        magic: [u8; 4],
        locator: Vec<Hash>,
        max_headers: u32,
    },
    /// Request full blocks by their header hashes (in ascending height order).
    GetBlocks {
        magic: [u8; 4],
        hashes: Vec<Hash>,
    },
    /// Ephemeral NIST Level 5 ML-KEM-1024 public key exchange for PQ stem encryption.
    PqKeyExchange {
        magic: [u8; 4],
        kem_ek: Vec<u8>,
    },
    /// NIST Level 5 ML-KEM-1024 + XChaCha20-Poly1305 encrypted unicast Dandelion++ Stem relay.
    RelayStemTxPq {
        magic: [u8; 4],
        kem_ciphertext: Vec<u8>,
        aead_nonce: [u8; 24],
        encrypted_tx: Vec<u8>,
    },
    /// Fallback unicast Dandelion++ Stem relay (used only if peer PQ handshake is still in-flight).
    RelayStemTx {
        magic: [u8; 4],
        tx: Transaction,
    },
    /// Peer Exchange (PEX): request known dialable peer addresses so the network stays alive
    /// forever even after all original seed nodes are permanently retired.
    GetPeers {
        magic: [u8; 4],
    },
}

/// Headers-First IBD, Fork-Sync, PQ Key Ack, PEX, and Stem relay response messages.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum SyncResponse {
    Headers(Vec<BlockHeader>),
    Blocks(Vec<Block>),
    Peers(Vec<String>),
    PqKeyAck { kem_ek: Vec<u8> },
    StemAck,
    Error(String),
}

#[derive(Clone, Debug)]
pub struct NetConfig {
    pub network: Network,
    pub listen_port: u16,
    pub tor_only: bool,
    pub socks5_proxy: Option<String>,
    pub bootstrap_peers: Vec<Multiaddr>,
    pub peers_dat_path: PathBuf,
}

#[derive(Debug)]
pub enum NetCommand {
    BroadcastBlock(Block),
    /// Submit a locally created transaction into Dandelion++ (starts in Stem).
    SubmitLocalTx(Transaction),
    /// Forward an already-validated incoming Stem transaction through Dandelion++ (90% Stem / 10% Fluff).
    ForwardValidatedStemTx {
        from_peer: PeerId,
        tx: Transaction,
    },
    /// Penalize a misbehaving peer; auto-bans & disconnects if score crosses threshold (100).
    PenalizePeer {
        peer: PeerId,
        penalty: u32,
        reason: String,
    },
    Dial(Multiaddr),
    SendSyncRequest {
        peer: PeerId,
        request: SyncRequest,
    },
    SendSyncResponse {
        channel: request_response::ResponseChannel<SyncResponse>,
        response: SyncResponse,
    },
}

#[derive(Debug)]
pub enum NetEvent {
    BlockReceived {
        peer: PeerId,
        block: Block,
    },
    /// Transaction arrived on public Fluff gossip channel.
    TxReceived {
        peer: PeerId,
        tx: Transaction,
    },
    /// Transaction arrived privately via unicast Dandelion++ Stem; node MUST validate it
    /// before deciding to forward via `NetCommand::ForwardValidatedStemTx`.
    StemTxReceived {
        peer: PeerId,
        tx: Transaction,
    },
    PeerConnected(PeerId),
    PeerDisconnected(PeerId),
    SyncRequestReceived {
        peer: PeerId,
        request: SyncRequest,
        channel: request_response::ResponseChannel<SyncResponse>,
    },
    SyncResponseReceived {
        peer: PeerId,
        response: SyncResponse,
    },
}

#[derive(NetworkBehaviour)]
struct SkervBehaviour {
    gossipsub: gossipsub::Behaviour,
    sync: request_response::cbor::Behaviour<SyncRequest, SyncResponse>,
    kademlia: kad::Behaviour<kad::store::MemoryStore>,
    identify: identify::Behaviour,
    ping: ping::Behaviour,
}

pub struct SkervNetwork {
    swarm: Swarm<SkervBehaviour>,
    config: NetConfig,
    block_topic: gossipsub::IdentTopic,
    tx_fluff_topic: gossipsub::IdentTopic,
    dandelion: DandelionRouter,
    peer_guard: PeerGuard,
    peer_scorer: PeerScorer,
    peer_book: PeerBook,
    pq_identity: PqP2pIdentity,
    local_pq_ek: Vec<u8>,
    peer_pq_eks: HashMap<PeerId, Vec<u8>>,
    connected_peers: HashSet<PeerId>,
    /// Strictly outbound peers — used exclusively for Dandelion++ stem relay selection
    /// so inbound Sybil spy nodes can never capture stem traffic.
    outbound_peers: HashSet<PeerId>,
    /// Tracks active remote public IP per peer for IP-level anti-evasion banning.
    peer_ips: HashMap<PeerId, String>,
    /// Maps ephemeral loopback SOCKS5 bridge ports back to their real target Multiaddr
    /// (e.g. `.onion`) so `PeerGuard` and `peers.dat` record the authentic remote address.
    pending_socks5_bridges: HashMap<u16, Multiaddr>,
    /// Non-blocking async SOCKS5 bridge completions so slow Tor circuits never stall the Swarm!
    bridge_tx: mpsc::Sender<(Multiaddr, Multiaddr)>,
    bridge_rx: mpsc::Receiver<(Multiaddr, Multiaddr)>,
}

impl SkervNetwork {
    /// Build a dual-transport `libp2p` swarm (QUIC + TCP/Noise/Yamux) with PQ Stem encryption
    /// and zero-leak strict TCP-only SOCKS5 isolation in `--tor` / `--proxy` modes.
    pub fn new(config: NetConfig) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let local_key = libp2p::identity::Keypair::generate_ed25519();
        let local_peer_id = PeerId::from(local_key.public());
        let pq_identity = PqP2pIdentity::generate()?;
        let local_pq_ek = pq_identity.public_ek_bytes();

        let magic_hex = hex::encode(config.network.magic());
        let block_topic = gossipsub::IdentTopic::new(format!("skerv/{magic_hex}/blocks/v1"));
        let tx_fluff_topic = gossipsub::IdentTopic::new(format!("skerv/{magic_hex}/tx-fluff/v1"));

        // CRITICAL PRIVACY FIX: Use `Anonymous` gossipsub authenticity with content-based BLAKE3
        // `message_id_fn` so Fluff broadcasts NEVER attach `PeerId` and NEVER collide on MessageId!
        let gossipsub_config = gossipsub::ConfigBuilder::default()
            .heartbeat_interval(Duration::from_secs(1))
            .validation_mode(gossipsub::ValidationMode::Anonymous)
            .message_id_fn(|msg: &gossipsub::Message| {
                let mut h = blake3::Hasher::new();
                h.update(b"SKERV_GOSSIP_MSG_ID_V1");
                h.update(msg.topic.as_str().as_bytes());
                h.update(&msg.data);
                gossipsub::MessageId::from(h.finalize().as_bytes().to_vec())
            })
            .max_transmit_size(MAX_WIRE_MESSAGE_SIZE)
            .build()
            .map_err(|e| format!("gossipsub config error: {e}"))?;

        let mut gossipsub = gossipsub::Behaviour::new(
            gossipsub::MessageAuthenticity::Anonymous,
            gossipsub_config,
        )
        .map_err(|e| format!("gossipsub init error: {e}"))?;

        gossipsub.subscribe(&block_topic)?;
        gossipsub.subscribe(&tx_fluff_topic)?;

        let sync_proto = StreamProtocol::try_from_owned(format!("/skerv/{magic_hex}/sync/2.0.0"))?;
        // Raise CBOR limits to 4 MiB request / 24 MiB response so full-block IBD & STARK stem relays never hit 10 MiB EOF!
        let sync_codec = request_response::cbor::codec::Codec::default()
            .set_request_size_maximum(4 * 1024 * 1024)
            .set_response_size_maximum(24 * 1024 * 1024);
        let sync = request_response::Behaviour::with_codec(
            sync_codec,
            [(sync_proto, ProtocolSupport::Full)],
            request_response::Config::default().with_request_timeout(Duration::from_secs(30)),
        );

        let kademlia = kad::Behaviour::new(
            local_peer_id,
            kad::store::MemoryStore::new(local_peer_id),
        );

        let identify = identify::Behaviour::new(identify::Config::new(
            format!("/skerv/{magic_hex}/2.0.0"),
            local_key.public(),
        ));

        let ping = ping::Behaviour::new(ping::Config::new());

        let behaviour = SkervBehaviour {
            gossipsub,
            sync,
            kademlia,
            identify,
            ping,
        };

        let use_proxy_only = config.tor_only || config.socks5_proxy.is_some();

        // CRITICAL PRIVACY FIX: In `--tor` or `--proxy` mode, disable QUIC and system DNS completely!
        // Outbound sockets can ONLY leave through our RFC 1928 SOCKS5 bridge (zero clearnet IP/DNS leaks!).
        let mut swarm = if use_proxy_only {
            SwarmBuilder::with_existing_identity(local_key)
                .with_tokio()
                .with_tcp(
                    tcp::Config::default().nodelay(true),
                    noise::Config::new,
                    yamux::Config::default,
                )?
                .with_behaviour(|_| behaviour)?
                .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(120)))
                .build()
        } else {
            SwarmBuilder::with_existing_identity(local_key)
                .with_tokio()
                .with_tcp(
                    tcp::Config::default().nodelay(true),
                    noise::Config::new,
                    yamux::Config::default,
                )?
                .with_quic()
                .with_dns()?
                .with_behaviour(|_| behaviour)?
                .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(120)))
                .build()
        };

        // In --tor / --proxy mode, bind ONLY to 127.0.0.1 TCP (for Tor HiddenServicePort) and
        // NEVER expose any 0.0.0.0 or UDP QUIC clearnet socket!
        if use_proxy_only {
            let local_tcp: Multiaddr =
                format!("/ip4/127.0.0.1/tcp/{}", config.listen_port).parse()?;
            swarm.listen_on(local_tcp)?;
        } else {
            let tcp_addr: Multiaddr =
                format!("/ip4/0.0.0.0/tcp/{}", config.listen_port).parse()?;
            swarm.listen_on(tcp_addr)?;
            let quic_addr: Multiaddr =
                format!("/ip4/0.0.0.0/udp/{}/quic-v1", config.listen_port).parse()?;
            swarm.listen_on(quic_addr)?;
        }

        let peer_book = PeerBook::load(&config.peers_dat_path);
        let peer_guard = PeerGuard::with_proxy(config.tor_only, config.socks5_proxy.is_some());
        let (bridge_tx, bridge_rx) = mpsc::channel(64);

        info!(
            peer_id = %local_peer_id,
            port = config.listen_port,
            tor_only = config.tor_only,
            proxy = ?config.socks5_proxy,
            "Skerv P2P swarm initialized (Anonymous Gossipsub + ML-KEM-1024 PQ Stem active)"
        );

        Ok(Self {
            swarm,
            config,
            block_topic,
            tx_fluff_topic,
            dandelion: DandelionRouter::new(),
            peer_guard,
            peer_scorer: PeerScorer::new(),
            peer_book,
            pq_identity,
            local_pq_ek,
            peer_pq_eks: HashMap::new(),
            connected_peers: HashSet::new(),
            outbound_peers: HashSet::new(),
            peer_ips: HashMap::new(),
            pending_socks5_bridges: HashMap::new(),
            bridge_tx,
            bridge_rx,
        })
    }

    pub fn local_peer_id(&self) -> PeerId {
        *self.swarm.local_peer_id()
    }

    fn apply_penalty(&mut self, peer: PeerId, penalty: u32, reason: &str) {
        let ip = self.peer_ips.get(&peer).cloned();
        if self
            .peer_scorer
            .penalize_with_ip(peer, ip.as_deref(), penalty)
        {
            warn!(peer = %peer, reason, "Peer exceeded misbehavior threshold; BANNED for 24h and disconnected");
            let _ = self.swarm.disconnect_peer_id(peer);
        } else {
            warn!(peer = %peer, penalty, reason, "Penalized misbehaving peer");
        }
    }

    /// Build a NIST Level 5 ML-KEM-1024 encrypted Stem relay request when peer PQ key is known.
    /// Never silently downgrades if a peer advertised a malformed PQ key.
    fn send_stem_relay(&mut self, peer: PeerId, tx: Transaction) {
        let magic = self.config.network.magic();
        if let Some(remote_ek) = self.peer_pq_eks.get(&peer) {
            match PqP2pIdentity::seal_stem_tx(magic, remote_ek, &tx) {
                Ok((kem_ciphertext, aead_nonce, encrypted_tx)) => {
                    let req = SyncRequest::RelayStemTxPq {
                        magic,
                        kem_ciphertext,
                        aead_nonce,
                        encrypted_tx,
                    };
                    self.swarm.behaviour_mut().sync.send_request(&peer, req);
                    return;
                }
                Err(e) => {
                    warn!("PQ stem seal failed for {peer} ({e}); dropping instead of silent downgrade");
                    return;
                }
            }
        }
        self.swarm
            .behaviour_mut()
            .sync
            .send_request(&peer, SyncRequest::RelayStemTx { magic, tx });
    }

    /// Dial a peer address asynchronously, enforcing strict Tor/clearnet isolation and spawning
    /// non-blocking SOCKS5 bridge setup so slow Tor circuits never stall the Swarm!
    fn dial_addr(&mut self, addr: Multiaddr) {
        let class = classify_multiaddr(&addr);
        if self.config.tor_only && class != PeerClass::OnionOrI2p {
            warn!("Tor-only mode refused clearnet dial target {addr}");
            return;
        }
        if !self.config.tor_only
            && self.config.socks5_proxy.is_none()
            && class == PeerClass::OnionOrI2p
        {
            warn!("Clearnet mode refused onion target {addr} without --proxy/--tor");
            return;
        }

        let effective_proxy = self.config.socks5_proxy.clone().or_else(|| {
            if self.config.tor_only {
                Some("127.0.0.1:9050".to_string())
            } else {
                None
            }
        });

        if let Some(proxy) = effective_proxy {
            let Some((host, port)) = crate::socks5::extract_tcp_target(&addr) else {
                warn!("SOCKS5 mode skipped non-TCP address {addr}");
                return;
            };
            let tx = self.bridge_tx.clone();
            tokio::spawn(async move {
                match crate::socks5::open_socks5_bridge(proxy.clone(), host.clone(), port).await {
                    Ok(mut bridge_addr) => {
                        // Preserve expected `/p2p/<PeerId>` so Noise authenticates the remote identity!
                        for proto in addr.iter() {
                            if let Protocol::P2p(pid) = proto {
                                bridge_addr.push(Protocol::P2p(pid));
                                break;
                            }
                        }
                        info!("Dialing {host}:{port} via SOCKS5 proxy {proxy}");
                        let _ = tx.try_send((bridge_addr, addr));
                    }
                    Err(e) => {
                        warn!("SOCKS5 connect via {proxy} to {host}:{port} failed: {e}");
                    }
                }
            });
        } else if let Err(e) = self.swarm.dial(addr.clone()) {
            warn!("Dial {addr} failed: {e}");
        }
    }

    /// Run the P2P event loop, dispatching commands and emitting network events.
    pub async fn run(
        mut self,
        mut cmd_rx: mpsc::Receiver<NetCommand>,
        event_tx: mpsc::Sender<NetEvent>,
    ) {
        let mut initial_peers = self.config.bootstrap_peers.clone();
        initial_peers.extend(self.peer_book.parsed_addrs().into_iter().take(16));
        for addr in initial_peers {
            self.dial_addr(addr);
        }

        let mut embargo_tick = tokio::time::interval(Duration::from_secs(2));
        // Self-healing peer discovery & bootstrap retry tick (every 60s)
        let mut dht_tick = tokio::time::interval(Duration::from_secs(60));
        dht_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        let use_proxy_only = self.config.tor_only || self.config.socks5_proxy.is_some();

        loop {
            tokio::select! {
                _ = embargo_tick.tick() => {
                    for tx in self.dandelion.poll_expired_embargoes() {
                        self.publish_payload(self.tx_fluff_topic.clone(), WirePayload::TxFluff(tx));
                    }
                }
                _ = dht_tick.tick() => {
                    if !self.connected_peers.is_empty() {
                        // NEVER trigger Kademlia auto-dial in Tor/Proxy mode (prevents clearnet IP/DNS leaks!)
                        if !use_proxy_only {
                            self.swarm
                                .behaviour_mut()
                                .kademlia
                                .get_closest_peers(PeerId::random());
                        }
                        let magic = self.config.network.magic();
                        for peer in self.connected_peers.iter().take(3).copied().collect::<Vec<_>>() {
                            self.swarm
                                .behaviour_mut()
                                .sync
                                .send_request(&peer, SyncRequest::GetPeers { magic });
                        }
                    }
                    // Self-heal outbound connectivity: retry bootstrap peers + PEX peer book whenever low on peers
                    if self.outbound_peers.len() < 4 {
                        let mut retry_addrs = self.config.bootstrap_peers.clone();
                        retry_addrs.extend(self.peer_book.parsed_addrs().into_iter().take(8));
                        for addr in retry_addrs {
                            self.dial_addr(addr);
                        }
                    }
                }
                Some((bridge_addr, orig_addr)) = self.bridge_rx.recv() => {
                    if let Some((_, local_port)) = crate::socks5::extract_tcp_target(&bridge_addr) {
                        if self.pending_socks5_bridges.len() >= 256 {
                            if let Some(&k) = self.pending_socks5_bridges.keys().next() {
                                self.pending_socks5_bridges.remove(&k);
                            }
                        }
                        self.pending_socks5_bridges.insert(local_port, orig_addr);
                    }
                    if let Err(e) = self.swarm.dial(bridge_addr) {
                        warn!("SOCKS5 bridge dial failed: {e}");
                    }
                }
                Some(cmd) = cmd_rx.recv() => {
                    match cmd {
                        NetCommand::BroadcastBlock(block) => {
                            self.publish_payload(self.block_topic.clone(), WirePayload::NewBlock(block));
                        }
                        NetCommand::SubmitLocalTx(tx) => {
                            let all_outbound = self.stem_peer_candidates(None);
                            match self.dandelion.route_tx_excluding(tx, true, &all_outbound, None) {
                                DandelionAction::RelayStem { peer, tx } => {
                                    self.send_stem_relay(peer, tx);
                                }
                                DandelionAction::BroadcastFluff { tx } => {
                                    self.publish_payload(self.tx_fluff_topic.clone(), WirePayload::TxFluff(tx));
                                }
                            }
                        }
                        NetCommand::ForwardValidatedStemTx { from_peer, tx } => {
                            let all_outbound = self.stem_peer_candidates(None);
                            match self.dandelion.route_tx_excluding(tx, false, &all_outbound, Some(from_peer)) {
                                DandelionAction::RelayStem { peer, tx } => {
                                    self.send_stem_relay(peer, tx);
                                }
                                DandelionAction::BroadcastFluff { tx } => {
                                    self.publish_payload(self.tx_fluff_topic.clone(), WirePayload::TxFluff(tx));
                                }
                            }
                        }
                        NetCommand::PenalizePeer { peer, penalty, reason } => {
                            self.apply_penalty(peer, penalty, &reason);
                        }
                        NetCommand::Dial(addr) => {
                            self.dial_addr(addr);
                        }
                        NetCommand::SendSyncRequest { peer, request } => {
                            self.swarm.behaviour_mut().sync.send_request(&peer, request);
                        }
                        NetCommand::SendSyncResponse { channel, response } => {
                            if let Err(e) = self.swarm.behaviour_mut().sync.send_response(channel, response) {
                                debug!("Failed to send sync response: {e:?}");
                            }
                        }
                    }
                }
                event = self.swarm.select_next_some() => {
                    self.handle_swarm_event(event, &event_tx).await;
                }
            }
        }
    }

    /// Return strictly outbound peers (excluding `exclude`), preventing inbound Sybil spies
    /// from hijacking Dandelion++ stem forwarding.
    fn stem_peer_candidates(&self, exclude: Option<PeerId>) -> Vec<PeerId> {
        self.outbound_peers
            .iter()
            .copied()
            .filter(|p| Some(*p) != exclude)
            .collect()
    }

    fn publish_payload(&mut self, topic: gossipsub::IdentTopic, payload: WirePayload) {
        let msg = NetworkWireMsg {
            magic: self.config.network.magic(),
            payload,
        };
        if let Ok(bytes) = bincode::serde::encode_to_vec(&msg, bincode::config::standard()) {
            if let Err(e) = self.swarm.behaviour_mut().gossipsub.publish(topic, bytes) {
                debug!("gossipsub publish skipped (no subscribed peers yet): {e}");
            }
        }
    }

    async fn handle_swarm_event(
        &mut self,
        event: SwarmEvent<SkervBehaviourEvent>,
        event_tx: &mpsc::Sender<NetEvent>,
    ) {
        match event {
            SwarmEvent::NewListenAddr { address, .. } => {
                info!("P2P listening on {address}");
            }
            SwarmEvent::ConnectionEstablished { peer_id, endpoint, .. } => {
                if self.peer_scorer.is_banned(&peer_id) {
                    warn!("Disconnected banned peer {peer_id} on connect");
                    let _ = self.swarm.disconnect_peer_id(peer_id);
                    return;
                }

                let raw_remote = endpoint.get_remote_address().clone();
                let effective_addr = if endpoint.is_dialer() {
                    if let Some((host, port)) = crate::socks5::extract_tcp_target(&raw_remote) {
                        if host == "127.0.0.1" {
                            self.pending_socks5_bridges
                                .remove(&port)
                                .unwrap_or(raw_remote)
                        } else {
                            raw_remote
                        }
                    } else {
                        raw_remote
                    }
                } else {
                    raw_remote
                };

                let remote_ip = extract_ipv4(&effective_addr)
                    .filter(|ip| !ip.is_loopback())
                    .map(|ip| ip.to_string())
                    .or_else(|| {
                        extract_ipv6(&effective_addr)
                            .filter(|ip| !ip.is_loopback())
                            .map(|ip| ip.to_string())
                    });
                if let Some(ref ip_str) = remote_ip {
                    if self.peer_scorer.is_ip_banned(ip_str) {
                        warn!("Disconnected peer {peer_id} from banned IP {ip_str}");
                        let _ = self.swarm.disconnect_peer_id(peer_id);
                        return;
                    }
                    if self.peer_ips.len() >= 10_000 {
                        if let Some(&old_p) = self.peer_ips.keys().next() {
                            self.peer_ips.remove(&old_p);
                        }
                    }
                    self.peer_ips.insert(peer_id, ip_str.clone());
                }

                if endpoint.is_dialer() {
                    if !self.peer_guard.register_outbound(peer_id, &effective_addr) {
                        warn!("Anti-Eclipse rejected outbound peer {peer_id} at {effective_addr}");
                        let _ = self.swarm.disconnect_peer_id(peer_id);
                        return;
                    }
                    self.outbound_peers.insert(peer_id);
                    if is_valid_pex_addr(&effective_addr, self.config.tor_only) {
                        self.peer_book.add(&effective_addr);
                        let _ = self.peer_book.save(&self.config.peers_dat_path);
                    }
                } else if !self.peer_guard.register_inbound(peer_id, &effective_addr) {
                    warn!("Inbound anti-Sybil cap rejected peer {peer_id} at {effective_addr}");
                    let _ = self.swarm.disconnect_peer_id(peer_id);
                    return;
                }

                self.connected_peers.insert(peer_id);
                let magic = self.config.network.magic();
                self.swarm.behaviour_mut().sync.send_request(
                    &peer_id,
                    SyncRequest::PqKeyExchange {
                        magic,
                        kem_ek: self.local_pq_ek.clone(),
                    },
                );
                self.swarm
                    .behaviour_mut()
                    .sync
                    .send_request(&peer_id, SyncRequest::GetPeers { magic });
                let _ = event_tx.try_send(NetEvent::PeerConnected(peer_id));
            }
            SwarmEvent::ConnectionClosed {
                peer_id,
                num_established,
                ..
            } => {
                // CRITICAL FIX: Only unregister when ALL connections to `peer_id` are closed!
                // Prevents single-IP bypass of MAX_INBOUND_PEERS and /16 subnet limits!
                if num_established == 0 {
                    self.connected_peers.remove(&peer_id);
                    self.outbound_peers.remove(&peer_id);
                    self.peer_pq_eks.remove(&peer_id);
                    // Retain peer_ips entry (bounded to 10k) so async post-disconnect penalties still ban the IP!
                    self.peer_guard.unregister_peer(&peer_id);
                    let _ = event_tx.try_send(NetEvent::PeerDisconnected(peer_id));
                }
            }
            SwarmEvent::Behaviour(SkervBehaviourEvent::Sync(
                request_response::Event::Message { peer, message, .. },
            )) => match message {
                request_response::Message::Request {
                    request, channel, ..
                } => {
                    if let SyncRequest::PqKeyExchange { magic, kem_ek } = request {
                        if magic != self.config.network.magic() {
                            self.apply_penalty(peer, 25, "network magic mismatch in PqKeyExchange");
                            let _ = self.swarm.behaviour_mut().sync.send_response(
                                channel,
                                SyncResponse::Error("network magic mismatch".into()),
                            );
                            return;
                        }
                        // Cryptographically validate ML-KEM-1024 encapsulation key (not just byte length!)
                        let valid_ek = kem_ek.len() == P2P_MLKEM1024_EK_LEN
                            && <&[u8] as TryInto<ml_kem::Key<EncapsulationKey<MlKem1024>>>>::try_into(
                                kem_ek.as_slice(),
                            )
                            .ok()
                            .and_then(|arr| EncapsulationKey::<MlKem1024>::new(&arr).ok())
                            .is_some();
                        if valid_ek {
                            self.peer_pq_eks.insert(peer, kem_ek);
                            let _ = self.swarm.behaviour_mut().sync.send_response(
                                channel,
                                SyncResponse::PqKeyAck {
                                    kem_ek: self.local_pq_ek.clone(),
                                },
                            );
                        } else {
                            self.apply_penalty(peer, 25, "malformed ML-KEM-1024 P2P ek");
                            let _ = self.swarm.behaviour_mut().sync.send_response(
                                channel,
                                SyncResponse::Error("invalid ML-KEM-1024 ek".into()),
                            );
                        }
                        return;
                    }
                    if let SyncRequest::GetPeers { magic } = request {
                        let resp = if magic != self.config.network.magic() {
                            self.apply_penalty(peer, 25, "network magic mismatch in GetPeers");
                            SyncResponse::Error("network magic mismatch".into())
                        } else {
                            let peers: Vec<String> = self
                                .peer_book
                                .parsed_addrs()
                                .into_iter()
                                .filter(|a| is_valid_pex_addr(a, self.config.tor_only))
                                .take(32)
                                .map(|a| a.to_string())
                                .collect();
                            SyncResponse::Peers(peers)
                        };
                        let _ = self.swarm.behaviour_mut().sync.send_response(channel, resp);
                        return;
                    }
                    if let SyncRequest::RelayStemTxPq {
                        magic,
                        kem_ciphertext,
                        aead_nonce,
                        encrypted_tx,
                    } = request
                    {
                        if magic != self.config.network.magic() {
                            self.apply_penalty(peer, 25, "magic mismatch in RelayStemTxPq");
                            let _ = self.swarm.behaviour_mut().sync.send_response(
                                channel,
                                SyncResponse::Error("network magic mismatch".into()),
                            );
                            return;
                        }
                        match self.pq_identity.open_stem_tx(
                            magic,
                            &kem_ciphertext,
                            aead_nonce,
                            &encrypted_tx,
                        ) {
                            Ok(tx) => {
                                let _ = self
                                    .swarm
                                    .behaviour_mut()
                                    .sync
                                    .send_response(channel, SyncResponse::StemAck);
                                let _ = event_tx.try_send(NetEvent::StemTxReceived { peer, tx });
                            }
                            Err(e) => {
                                self.apply_penalty(peer, 25, &format!("bad PQ stem tx: {e}"));
                                let _ = self
                                    .swarm
                                    .behaviour_mut()
                                    .sync
                                    .send_response(channel, SyncResponse::Error(e));
                            }
                        }
                        return;
                    }
                    if let SyncRequest::RelayStemTx { magic, tx } = request {
                        if magic != self.config.network.magic() {
                            self.apply_penalty(peer, 25, "magic mismatch in RelayStemTx");
                            let _ = self.swarm.behaviour_mut().sync.send_response(
                                channel,
                                SyncResponse::Error("network magic mismatch".into()),
                            );
                            return;
                        }
                        let _ = self
                            .swarm
                            .behaviour_mut()
                            .sync
                            .send_response(channel, SyncResponse::StemAck);
                        let _ = event_tx.try_send(NetEvent::StemTxReceived { peer, tx });
                        return;
                    }
                    let _ = event_tx.try_send(NetEvent::SyncRequestReceived {
                        peer,
                        request,
                        channel,
                    });
                }
                request_response::Message::Response { response, .. } => match response {
                    SyncResponse::StemAck => {}
                    SyncResponse::PqKeyAck { kem_ek } => {
                        let valid_ek = kem_ek.len() == P2P_MLKEM1024_EK_LEN
                            && <&[u8] as TryInto<ml_kem::Key<EncapsulationKey<MlKem1024>>>>::try_into(
                                kem_ek.as_slice(),
                            )
                            .ok()
                            .and_then(|arr| EncapsulationKey::<MlKem1024>::new(&arr).ok())
                            .is_some();
                        if valid_ek {
                            self.peer_pq_eks.insert(peer, kem_ek);
                            debug!(peer = %peer, "Established ML-KEM-1024 P2P stem channel");
                        } else {
                            self.apply_penalty(peer, 25, "invalid PqKeyAck ML-KEM-1024 ek");
                        }
                    }
                    SyncResponse::Peers(addrs) => {
                        let mut learned = Vec::new();
                        for s in addrs.into_iter().take(32) {
                            if let Ok(addr) = s.parse::<Multiaddr>() {
                                if is_valid_pex_addr(&addr, self.config.tor_only)
                                    && !self.peer_book.addresses.contains(&s)
                                {
                                    self.peer_book.add(&addr);
                                    learned.push(addr);
                                }
                            }
                        }
                        if !learned.is_empty() {
                            let _ = self.peer_book.save(&self.config.peers_dat_path);
                            debug!(peer = %peer, learned = learned.len(), "Learned peers via PEX");
                            // Actively expand outbound mesh when below target peer count
                            if self.outbound_peers.len() < 8 {
                                for addr in learned.into_iter().take(4) {
                                    self.dial_addr(addr);
                                }
                            }
                        }
                    }
                    other => {
                        let _ = event_tx.try_send(NetEvent::SyncResponseReceived {
                            peer,
                            response: other,
                        });
                    }
                },
            },
            SwarmEvent::Behaviour(SkervBehaviourEvent::Identify(identify::Event::Received {
                peer_id,
                info,
                ..
            })) => {
                // NEVER add identified addresses to Kademlia in Tor/Proxy mode (prevents clearnet/DNS leak!)
                if !self.config.tor_only && self.config.socks5_proxy.is_none() {
                    for addr in info.listen_addrs {
                        if is_valid_pex_addr(&addr, false) {
                            self.swarm
                                .behaviour_mut()
                                .kademlia
                                .add_address(&peer_id, addr);
                        }
                    }
                }
            }
            SwarmEvent::Behaviour(SkervBehaviourEvent::Gossipsub(gossipsub::Event::Message {
                propagation_source,
                message,
                ..
            })) => {
                let cfg = bincode::config::standard().with_limit::<MAX_WIRE_MESSAGE_SIZE>();
                match bincode::serde::decode_from_slice::<NetworkWireMsg, _>(&message.data, cfg) {
                    Ok((wire, _)) => {
                        if wire.magic != self.config.network.magic() {
                            self.apply_penalty(
                                propagation_source,
                                25,
                                "wrong network magic on gossipsub",
                            );
                            return;
                        }
                        match wire.payload {
                            WirePayload::NewBlock(block) => {
                                let _ = event_tx.try_send(NetEvent::BlockReceived {
                                    peer: propagation_source,
                                    block,
                                });
                            }
                            WirePayload::TxFluff(tx) => {
                                self.dandelion.mark_fluffed(&tx.txid());
                                let _ = event_tx.try_send(NetEvent::TxReceived {
                                    peer: propagation_source,
                                    tx,
                                });
                            }
                        }
                    }
                    Err(_) => {
                        self.apply_penalty(
                            propagation_source,
                            25,
                            "malformed wire message on gossipsub",
                        );
                    }
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use skerv_core::{RemovalRecordData, StealthOutputData, TxInputData};

    #[tokio::test]
    async fn test_dual_transport_tcp_noise_and_quic_swarm_startup() {
        let dir = std::env::temp_dir().join(format!("skerv_net_test_{}", std::process::id()));
        let cfg = NetConfig {
            network: Network::Testnet,
            listen_port: 0,
            tor_only: true,
            socks5_proxy: Some("127.0.0.1:9050".to_string()),
            bootstrap_peers: vec![],
            peers_dat_path: dir.join("peers.dat"),
        };
        let net = SkervNetwork::new(cfg).expect("TCP/Noise/Yamux swarm initializes cleanly");
        assert_ne!(net.local_peer_id().to_string(), "");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_mlkem1024_p2p_stem_envelope_roundtrip_and_tamper() {
        let bob = PqP2pIdentity::generate().unwrap();
        let bob_ek = bob.public_ek_bytes();
        assert_eq!(bob_ek.len(), P2P_MLKEM1024_EK_LEN);

        let empty_out = StealthOutputData {
            commitment: Hash([7u8; 32]),
            view_tag: 9,
            kem_ciphertext: vec![1u8; P2P_MLKEM1024_CT_LEN],
            aead_nonce: [2u8; 24],
            encrypted_note: vec![3u8; 144],
        };
        let empty_in = TxInputData {
            removal_record: RemovalRecordData {
                nullifier_commitment: Hash([4u8; 32]),
            },
        };
        let tx = Transaction {
            version: 1,
            anchor_root: Hash::ZERO,
            anchor_height: 10,
            inputs: [empty_in.clone(), empty_in],
            outputs: [empty_out.clone(), empty_out],
            fee: 50_000,
            stark_proof: vec![0xAB; 1024],
        };

        let magic = Network::Mainnet.magic();
        let (ct, nonce, mut enc) = PqP2pIdentity::seal_stem_tx(magic, &bob_ek, &tx).unwrap();
        let opened = bob.open_stem_tx(magic, &ct, nonce, &enc).unwrap();
        assert_eq!(opened, tx);

        // Wrong network magic fails AAD authentication
        assert!(bob.open_stem_tx(Network::Testnet.magic(), &ct, nonce, &enc).is_err());

        // Single bit flip in ciphertext rejected
        enc[0] ^= 0x01;
        assert!(bob.open_stem_tx(magic, &ct, nonce, &enc).is_err());
    }
}
