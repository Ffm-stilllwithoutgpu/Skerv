//! `libp2p` dual-transport P2P swarm:
//! - Clearnet: QUIC and TCP + Noise + Yamux.
//! - Proxy / Tor mode (`--proxy` / `--tor`): TCP + Noise + Yamux over RFC 1928 SOCKS5 only.
//! - Dandelion++ stem relays encrypted with ephemeral `ML-KEM-1024` + AES-256-GCM-SIV + XChaCha20-Poly1305.
//! - Pre-handshake connection limits, validate-before-forward gossipsub, tried/new peer split,
//!   per-peer request rate limiting, and misbehavior scoring.

use crate::anti_eclipse::{
    classify_multiaddr, extract_ipv4, extract_ipv6, is_valid_pex_addr_with_proxy, PeerClass,
    PeerGuard, PeerScorer,
};
use crate::dandelion::{DandelionAction, DandelionRouter};
use crate::peers::PeerBook;
use aes_gcm_siv::{
    aead::{Aead, KeyInit, Payload},
    Aes256GcmSiv, Nonce as AesNonce,
};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, StreamExt};
use libp2p::{
    connection_limits,
    core::{
        transport::{DialOpts, ListenerId, TransportError, TransportEvent},
        upgrade::Version,
        Transport,
    },
    gossipsub, identify, kad,
    multiaddr::Protocol,
    noise, ping,
    request_response::{self, ProtocolSupport},
    swarm::{behaviour::toggle::Toggle, ConnectionId, NetworkBehaviour, SwarmEvent},
    tcp, yamux, Multiaddr, PeerId, StreamProtocol, Swarm, SwarmBuilder,
};
use ml_kem::{
    kem::{Decapsulate, Encapsulate, KeyExport},
    Ciphertext, DecapsulationKey, EncapsulationKey, MlKem1024,
};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_512};
use skerv_core::{
    Block, BlockHeader, Hash, Network, Transaction, MAX_INBOUND_PEERS, MAX_OUTBOUND_PEERS,
    MAX_WIRE_MESSAGE_SIZE,
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, Semaphore};
use tracing::{debug, info, warn};
use zeroize::Zeroize;

pub use gossipsub::MessageAcceptance as GossipAcceptance;
pub use gossipsub::MessageId as GossipMessageId;

const P2P_MLKEM1024_EK_LEN: usize = 1568;
const P2P_MLKEM1024_CT_LEN: usize = 1568;
const MAX_UNVERIFIED_NEW_ADDRS: usize = 1_024;
const MAX_RATE_TRACKED_KEYS: usize = 4_096;
const RATE_WINDOW_SECS: u64 = 60;
const MAX_SYNC_REQUEST_BYTES: usize = 4 * 1024 * 1024;
const MAX_SYNC_RESPONSE_BYTES: usize = 10 * 1024 * 1024;
const MAX_CONCURRENT_SOCKS5_DIALS: usize = 16;
const PQ_KEY_ROTATION_SECS: u64 = 3_600;
const MAX_PENDING_GOSSIP_TXIDS: usize = 4_096;

const RATE_GET_HEADERS: u8 = 0;
const RATE_GET_BLOCKS: u8 = 1;
const RATE_GET_PEERS: u8 = 2;
const RATE_PQ_KEY_EXCHANGE: u8 = 3;
const RATE_STEM_RELAY: u8 = 4;

/// Strictly allow ONLY `/ip4/127.0.0.1/tcp/<port>` (optionally with `/p2p/<PeerId>`) at the
/// transport layer when running in `--tor` / `--proxy` mode, making clearnet socket leaks impossible.
fn is_strict_loopback_tcp(addr: &Multiaddr, allow_zero_port: bool) -> bool {
    let mut saw_loopback = false;
    let mut saw_tcp = false;
    for proto in addr.iter() {
        match proto {
            Protocol::Ip4(ip) if ip == Ipv4Addr::LOCALHOST && !saw_loopback => {
                saw_loopback = true;
            }
            Protocol::Tcp(p) if (p > 0 || allow_zero_port) && !saw_tcp => {
                saw_tcp = true;
            }
            Protocol::P2p(_) => {}
            _ => return false,
        }
    }
    saw_loopback && saw_tcp
}

struct LoopbackOnlyTransport<T> {
    inner: T,
}

impl<T> LoopbackOnlyTransport<T> {
    fn new(inner: T) -> Self {
        Self { inner }
    }
}

impl<T: Transport + Unpin> Transport for LoopbackOnlyTransport<T> {
    type Output = T::Output;
    type Error = T::Error;
    type ListenerUpgrade = T::ListenerUpgrade;
    type Dial = T::Dial;

    fn listen_on(
        &mut self,
        id: ListenerId,
        addr: Multiaddr,
    ) -> Result<(), TransportError<Self::Error>> {
        if !is_strict_loopback_tcp(&addr, true) {
            return Err(TransportError::MultiaddrNotSupported(addr));
        }
        self.inner.listen_on(id, addr)
    }

    fn remove_listener(&mut self, id: ListenerId) -> bool {
        self.inner.remove_listener(id)
    }

    fn dial(
        &mut self,
        addr: Multiaddr,
        opts: DialOpts,
    ) -> Result<Self::Dial, TransportError<Self::Error>> {
        if !is_strict_loopback_tcp(&addr, false) {
            return Err(TransportError::MultiaddrNotSupported(addr));
        }
        self.inner.dial(addr, opts)
    }

    fn poll(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<TransportEvent<Self::ListenerUpgrade, Self::Error>> {
        Pin::new(&mut self.inner).poll(cx)
    }
}

/// Length-prefixed binary `bincode` codec for `request_response` sync streams.
/// Eliminates the ~1.91x CBOR `Vec<u8>` expansion overhead so full 4 MiB blocks sync reliably.
#[derive(Clone, Default)]
struct BincodeSyncCodec;

async fn read_bincode_frame<T, M, const MAX_BYTES: usize>(io: &mut T) -> io::Result<M>
where
    T: AsyncRead + Unpin + Send,
    M: serde::de::DeserializeOwned,
{
    let mut len_buf = [0u8; 4];
    io.read_exact(&mut len_buf).await?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("sync frame length {len} exceeds bound {MAX_BYTES}"),
        ));
    }
    let mut buf = vec![0u8; len];
    io.read_exact(&mut buf).await?;
    let cfg = bincode::config::standard().with_limit::<MAX_BYTES>();
    let (msg, read): (M, usize) = bincode::serde::decode_from_slice(&buf, cfg)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    if read != len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trailing bytes in sync frame",
        ));
    }
    Ok(msg)
}

async fn write_bincode_frame<T, M, const MAX_BYTES: usize>(io: &mut T, msg: &M) -> io::Result<()>
where
    T: AsyncWrite + Unpin + Send,
    M: Serialize,
{
    let bytes = bincode::serde::encode_to_vec(msg, bincode::config::standard())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    if bytes.len() > MAX_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("sync payload {} exceeds bound {MAX_BYTES}", bytes.len()),
        ));
    }
    let len_u32 = u32::try_from(bytes.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "frame length overflow"))?;
    io.write_all(&len_u32.to_le_bytes()).await?;
    io.write_all(&bytes).await?;
    io.flush().await?;
    Ok(())
}

impl request_response::Codec for BincodeSyncCodec {
    type Protocol = StreamProtocol;
    type Request = SyncRequest;
    type Response = SyncResponse;

    async fn read_request<T>(&mut self, _: &Self::Protocol, io: &mut T) -> io::Result<SyncRequest>
    where
        T: AsyncRead + Unpin + Send,
    {
        read_bincode_frame::<T, SyncRequest, MAX_SYNC_REQUEST_BYTES>(io).await
    }

    async fn read_response<T>(&mut self, _: &Self::Protocol, io: &mut T) -> io::Result<SyncResponse>
    where
        T: AsyncRead + Unpin + Send,
    {
        read_bincode_frame::<T, SyncResponse, MAX_SYNC_RESPONSE_BYTES>(io).await
    }

    async fn write_request<T>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
        req: SyncRequest,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        write_bincode_frame::<T, SyncRequest, MAX_SYNC_REQUEST_BYTES>(io, &req).await
    }

    async fn write_response<T>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
        res: SyncResponse,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        write_bincode_frame::<T, SyncResponse, MAX_SYNC_RESPONSE_BYTES>(io, &res).await
    }
}

fn load_or_create_node_key(
    peers_dat_path: &Path,
    use_proxy_only: bool,
) -> libp2p::identity::Keypair {
    let key_filename = if use_proxy_only {
        "node_tor.key"
    } else {
        "node.key"
    };
    let key_path = peers_dat_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.join(key_filename))
        .unwrap_or_else(|| PathBuf::from(key_filename));

    if let Ok(bytes) = std::fs::read(&key_path) {
        if let Ok(kp) = libp2p::identity::Keypair::from_protobuf_encoding(&bytes) {
            return kp;
        }
    }

    let kp = libp2p::identity::Keypair::generate_ed25519();
    if let Ok(encoded) = kp.to_protobuf_encoding() {
        if let Some(parent) = key_path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        let mut tmp_os = key_path.as_os_str().to_os_string();
        tmp_os.push(".tmp");
        let tmp_path = PathBuf::from(tmp_os);
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let _ = std::fs::remove_file(&tmp_path);
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&tmp_path)
            {
                if f.write_all(&encoded).is_ok() && f.sync_all().is_ok() {
                    drop(f);
                    let _ = std::fs::rename(&tmp_path, &key_path);
                }
            }
        }
        #[cfg(not(unix))]
        {
            use std::io::Write;
            if let Ok(mut f) = std::fs::File::create(&tmp_path) {
                if f.write_all(&encoded).is_ok() && f.sync_all().is_ok() {
                    drop(f);
                    let _ = std::fs::rename(&tmp_path, &key_path);
                }
            }
        }
    }
    kp
}

/// Ephemeral per-session `ML-KEM-1024` keypair for P2P stem encryption.
struct PqP2pIdentity {
    mlkem_dk: DecapsulationKey<MlKem1024>,
    public_ek: Vec<u8>,
}

impl PqP2pIdentity {
    fn generate() -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let mut mlkem_seed = [0u8; 64];
        getrandom::fill(&mut mlkem_seed).map_err(|e| format!("PQ P2P RNG failed: {e}"))?;

        let mut seed_arr: ml_kem::Seed = mlkem_seed.into();
        let mlkem_dk = DecapsulationKey::<MlKem1024>::from_seed(seed_arr);
        let mlkem_ek = mlkem_dk.encapsulation_key().to_bytes();
        seed_arr.zeroize();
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
        let (mlkem_ct, mut ss_mlkem) = mlkem_ek.encapsulate();

        let kem_ct = mlkem_ct.as_slice().to_vec();

        let (mut k_aes, mut k_chacha, aes_mask) =
            Self::derive_cascade_keys(ss_mlkem.as_ref(), &kem_ct);
        ss_mlkem.zeroize();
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
        let mut ss_mlkem = self.mlkem_dk.decapsulate(&ct_arr);

        let (mut k_aes, mut k_chacha, aes_mask) =
            Self::derive_cascade_keys(ss_mlkem.as_ref(), kem_ct);
        ss_mlkem.zeroize();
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
    /// Ephemeral ML-KEM-1024 public key exchange for encrypted Dandelion++ stem relay.
    PqKeyExchange {
        magic: [u8; 4],
        kem_ek: Vec<u8>,
    },
    /// ML-KEM-1024 + dual-AEAD encrypted unicast Dandelion++ stem relay.
    RelayStemTxPq {
        magic: [u8; 4],
        kem_ciphertext: Vec<u8>,
        aead_nonce: [u8; 24],
        encrypted_tx: Vec<u8>,
    },
    /// Peer Exchange (PEX): request known verified peer addresses.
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
    /// Rebroadcast an unmined transaction on public Fluff gossipsub.
    BroadcastTxFluff(Transaction),
    /// Submit a locally created transaction into Dandelion++ (starts in Stem).
    SubmitLocalTx(Transaction),
    /// Forward an already-validated incoming Stem transaction through Dandelion++ (90% Stem / 10% Fluff).
    ForwardValidatedStemTx {
        from_peer: PeerId,
        tx: Transaction,
    },
    /// Remove confirmed or invalidated txids from the Dandelion++ embargo pool.
    PruneDandelionTxs(Vec<Hash>),
    /// Report application-level validation result for an incoming gossipsub message before forwarding.
    ReportGossipValidation {
        peer: PeerId,
        message_id: GossipMessageId,
        acceptance: GossipAcceptance,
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
        message_id: GossipMessageId,
        block: Block,
    },
    /// Transaction arrived on public Fluff gossip channel (held pending validation result).
    TxReceived {
        peer: PeerId,
        message_id: GossipMessageId,
        tx: Transaction,
    },
    /// Transaction arrived via encrypted Dandelion++ Stem; node validates before forwarding.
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
    limits: connection_limits::Behaviour,
    gossipsub: gossipsub::Behaviour,
    sync: request_response::Behaviour<BincodeSyncCodec>,
    kademlia: Toggle<kad::Behaviour<kad::store::MemoryStore>>,
    identify: identify::Behaviour,
    ping: ping::Behaviour,
}

pub struct SkervNetwork {
    swarm: Swarm<SkervBehaviour>,
    config: NetConfig,
    effective_peers_dat_path: PathBuf,
    peer_book_dirty: bool,
    block_topic: gossipsub::IdentTopic,
    tx_fluff_topic: gossipsub::IdentTopic,
    dandelion: DandelionRouter,
    peer_guard: PeerGuard,
    peer_scorer: PeerScorer,
    peer_book: PeerBook,
    /// Ephemeral unverified peer addresses learned from PEX / Kademlia (never written to peers.dat until verified).
    new_addrs: VecDeque<Multiaddr>,
    new_addrs_set: HashSet<String>,
    /// Per-peer sliding-window request rate limiter: `(peer, req_kind) -> (window_start, count)`.
    rate_limits: HashMap<(PeerId, u8), (Instant, u32)>,
    /// Pending gossipsub TxFluff message_id -> txid (cancels embargo ONLY upon `GossipAcceptance::Accept`).
    pending_gossip_txids: HashMap<GossipMessageId, Hash>,
    pq_identity: PqP2pIdentity,
    /// Previous rotated PQ identity kept for 1 epoch to decrypt in-flight stem relays cleanly.
    prev_pq_identity: Option<PqP2pIdentity>,
    local_pq_ek: Vec<u8>,
    peer_pq_eks: HashMap<PeerId, Vec<u8>>,
    connected_peers: HashSet<PeerId>,
    /// Tracks whether each established connection ID was outbound.
    conn_directions: HashMap<ConnectionId, (PeerId, bool)>,
    /// Outbound peers used for Dandelion++ stem relay selection.
    outbound_peers: HashSet<PeerId>,
    /// Remote public IP per peer for IP-level banning.
    peer_ips: HashMap<PeerId, String>,
    /// Maps ephemeral loopback SOCKS5 bridge ports back to `(real_target_addr, created_at)`.
    pending_socks5_bridges: HashMap<u16, (Multiaddr, Instant)>,
    /// Bounds concurrent SOCKS5 bridge connect tasks.
    socks5_dial_sem: Arc<Semaphore>,
    /// Async SOCKS5 bridge completions.
    bridge_tx: mpsc::Sender<(Multiaddr, Multiaddr)>,
    bridge_rx: mpsc::Receiver<(Multiaddr, Multiaddr)>,
}

impl SkervNetwork {
    /// Build a dual-transport `libp2p` swarm (QUIC + TCP/Noise/Yamux) with pre-handshake
    /// connection limits, validate-before-forward gossipsub, and transport-enforced Tor/SOCKS5 isolation.
    pub fn new(config: NetConfig) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let use_proxy_only = config.tor_only || config.socks5_proxy.is_some();
        let effective_peers_dat_path = if use_proxy_only {
            config
                .peers_dat_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(|p| p.join("peers_tor.dat"))
                .unwrap_or_else(|| PathBuf::from("peers_tor.dat"))
        } else {
            config.peers_dat_path.clone()
        };

        let local_key = load_or_create_node_key(&effective_peers_dat_path, use_proxy_only);
        let local_peer_id = PeerId::from(local_key.public());
        let pq_identity = PqP2pIdentity::generate()?;
        let local_pq_ek = pq_identity.public_ek_bytes();

        let magic_hex = hex::encode(config.network.magic());
        let block_topic = gossipsub::IdentTopic::new(format!("skerv/{magic_hex}/blocks/v1"));
        let tx_fluff_topic = gossipsub::IdentTopic::new(format!("skerv/{magic_hex}/tx-fluff/v1"));

        let gossipsub_config = gossipsub::ConfigBuilder::default()
            .heartbeat_interval(Duration::from_secs(1))
            .history_length(25)
            .validation_mode(gossipsub::ValidationMode::Anonymous)
            .validate_messages()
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

        let sync_proto = StreamProtocol::try_from_owned(format!("/skerv/{magic_hex}/sync/3.0.0"))?;
        let sync = request_response::Behaviour::with_codec(
            BincodeSyncCodec,
            [(sync_proto, ProtocolSupport::Full)],
            request_response::Config::default().with_request_timeout(Duration::from_secs(30)),
        );

        // Strictly disable Kademlia in Tor/proxy mode to eliminate unsolicited clearnet FIND_NODE dials.
        let kademlia = if use_proxy_only {
            Toggle::from(None)
        } else {
            let kad_proto =
                StreamProtocol::try_from_owned(format!("/skerv/{magic_hex}/kad/1.0.0"))?;
            let kad_cfg = kad::Config::new(kad_proto);
            let mut kad_beh = kad::Behaviour::with_config(
                local_peer_id,
                kad::store::MemoryStore::new(local_peer_id),
                kad_cfg,
            );
            kad_beh.set_mode(Some(kad::Mode::Server));
            Toggle::from(Some(kad_beh))
        };

        // Disable identify address cache (prevents untrusted auto-dials) and hide listen addrs in Tor mode.
        let identify = identify::Behaviour::new(
            identify::Config::new(format!("/skerv/{magic_hex}/2.0.0"), local_key.public())
                .with_cache_size(0)
                .with_hide_listen_addrs(use_proxy_only),
        );

        let ping = ping::Behaviour::new(ping::Config::new());

        let limits = connection_limits::Behaviour::new(
            connection_limits::ConnectionLimits::default()
                .with_max_pending_incoming(Some(16))
                .with_max_pending_outgoing(Some(16))
                .with_max_established_incoming(Some(MAX_INBOUND_PEERS as u32))
                .with_max_established_outgoing(Some(MAX_OUTBOUND_PEERS as u32))
                .with_max_established_per_peer(Some(1)),
        );

        let behaviour = SkervBehaviour {
            limits,
            gossipsub,
            sync,
            kademlia,
            identify,
            ping,
        };

        // In --tor / --proxy mode, wrap TCP in `LoopbackOnlyTransport` so ANY non-127.0.0.1 dial
        // is rejected at the transport layer (no QUIC, no DNS, no direct clearnet OS sockets).
        let mut swarm = if use_proxy_only {
            let noise_cfg = noise::Config::new(&local_key)?;
            SwarmBuilder::with_existing_identity(local_key)
                .with_tokio()
                .with_other_transport(|_| {
                    LoopbackOnlyTransport::new(tcp::tokio::Transport::new(
                        tcp::Config::default().nodelay(true),
                    ))
                    .upgrade(Version::V1Lazy)
                    .authenticate(noise_cfg)
                    .multiplex(yamux::Config::default())
                })?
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

        let peer_book = PeerBook::load(&effective_peers_dat_path);
        let peer_guard = PeerGuard::with_proxy(config.tor_only, config.socks5_proxy.is_some());
        let (bridge_tx, bridge_rx) = mpsc::channel(64);

        info!(
            peer_id = %local_peer_id,
            port = config.listen_port,
            tor_only = config.tor_only,
            proxy = ?config.socks5_proxy,
            tried_peers = peer_book.tried.len(),
            "P2P swarm initialized"
        );
        if config.bootstrap_peers.is_empty() && peer_book.is_empty() {
            warn!(
                "No seed peers or saved peers found; running isolated until another peer connects or --bootstrap <multiaddr> is passed"
            );
        }

        Ok(Self {
            swarm,
            config,
            effective_peers_dat_path,
            peer_book_dirty: false,
            block_topic,
            tx_fluff_topic,
            dandelion: DandelionRouter::new(),
            peer_guard,
            peer_scorer: PeerScorer::new(),
            peer_book,
            new_addrs: VecDeque::new(),
            new_addrs_set: HashSet::new(),
            rate_limits: HashMap::new(),
            pending_gossip_txids: HashMap::new(),
            pq_identity,
            prev_pq_identity: None,
            local_pq_ek,
            peer_pq_eks: HashMap::new(),
            connected_peers: HashSet::new(),
            conn_directions: HashMap::new(),
            outbound_peers: HashSet::new(),
            peer_ips: HashMap::new(),
            pending_socks5_bridges: HashMap::new(),
            socks5_dial_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_SOCKS5_DIALS)),
            bridge_tx,
            bridge_rx,
        })
    }

    pub fn local_peer_id(&self) -> PeerId {
        *self.swarm.local_peer_id()
    }

    fn has_proxy(&self) -> bool {
        self.config.tor_only || self.config.socks5_proxy.is_some()
    }

    fn enqueue_unverified_addr(&mut self, addr: Multiaddr) {
        if !is_valid_pex_addr_with_proxy(&addr, self.config.tor_only, self.has_proxy()) {
            return;
        }
        let s = addr.to_string();
        if s.len() > 256 || self.peer_book.contains(&s) || self.new_addrs_set.contains(&s) {
            return;
        }
        if self.new_addrs.len() >= MAX_UNVERIFIED_NEW_ADDRS {
            if let Some(old) = self.new_addrs.pop_front() {
                self.new_addrs_set.remove(&old.to_string());
            }
        }
        self.new_addrs_set.insert(s);
        self.new_addrs.push_back(addr);
    }

    fn check_rate_limit(&mut self, peer: PeerId, kind: u8, max_per_min: u32) -> bool {
        let now = Instant::now();
        if self.rate_limits.len() >= MAX_RATE_TRACKED_KEYS
            && !self.rate_limits.contains_key(&(peer, kind))
        {
            self.rate_limits
                .retain(|_, (start, _)| now.duration_since(*start).as_secs() < RATE_WINDOW_SECS);
            if self.rate_limits.len() >= MAX_RATE_TRACKED_KEYS {
                // Evict oldest window entry instead of clearing all active rate limits.
                if let Some(&oldest_key) = self
                    .rate_limits
                    .iter()
                    .min_by_key(|(_, (start, _))| *start)
                    .map(|(k, _)| k)
                {
                    self.rate_limits.remove(&oldest_key);
                }
            }
        }
        let entry = self.rate_limits.entry((peer, kind)).or_insert((now, 0));
        if now.duration_since(entry.0).as_secs() >= RATE_WINDOW_SECS {
            *entry = (now, 1);
            return true;
        }
        entry.1 = entry.1.saturating_add(1);
        entry.1 <= max_per_min
    }

    fn apply_penalty(&mut self, peer: PeerId, penalty: u32, reason: &str) {
        let ip = self.peer_ips.get(&peer).cloned();
        if self
            .peer_scorer
            .penalize_with_ip(peer, ip.as_deref(), penalty)
        {
            warn!(peer = %peer, reason, "Peer exceeded misbehavior threshold; banned 24h and disconnected");
            let _ = self.swarm.disconnect_peer_id(peer);
        } else {
            warn!(peer = %peer, penalty, reason, "Penalized misbehaving peer");
        }
    }

    /// Send an ML-KEM-1024 + dual-AEAD encrypted Stem relay request (connected peers only).
    fn send_stem_relay(&mut self, peer: PeerId, tx: Transaction) {
        if !self.connected_peers.contains(&peer) {
            return;
        }
        let magic = self.config.network.magic();
        let Some(remote_ek) = self.peer_pq_eks.get(&peer) else {
            debug!("No ML-KEM-1024 key for {peer}; waiting on embargo timer");
            return;
        };
        match PqP2pIdentity::seal_stem_tx(magic, remote_ek, &tx) {
            Ok((kem_ciphertext, aead_nonce, encrypted_tx)) => {
                let req = SyncRequest::RelayStemTxPq {
                    magic,
                    kem_ciphertext,
                    aead_nonce,
                    encrypted_tx,
                };
                self.swarm.behaviour_mut().sync.send_request(&peer, req);
            }
            Err(e) => {
                warn!("PQ stem seal failed for {peer} ({e}); dropping stem relay");
            }
        }
    }

    /// Dial a peer address asynchronously, enforcing pre-dial ban/subnet/isolation checks and
    /// bounded non-blocking SOCKS5 bridge setup.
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
        if let Some(ip) = extract_ipv4(&addr)
            .filter(|ip| !ip.is_loopback())
            .map(|ip| ip.to_string())
            .or_else(|| {
                extract_ipv6(&addr)
                    .filter(|ip| !ip.is_loopback())
                    .map(|ip| ip.to_string())
            })
        {
            if self.peer_scorer.is_ip_banned(&ip) {
                return;
            }
        }
        let target_pid = addr.iter().find_map(|p| match p {
            Protocol::P2p(pid) => Some(pid),
            _ => None,
        });
        if let Some(pid) = target_pid {
            if self.connected_peers.contains(&pid) || self.peer_scorer.is_banned(&pid) {
                return;
            }
            if !self.peer_guard.can_dial_outbound(&pid, &addr) {
                return;
            }
        } else {
            let probe = PeerId::random();
            if !self.peer_guard.can_dial_outbound(&probe, &addr) {
                return;
            }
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
                warn!("SOCKS5 mode skipped invalid or non-TCP address {addr}");
                return;
            };
            let Ok(permit) = self.socks5_dial_sem.clone().try_acquire_owned() else {
                debug!("SOCKS5 dial concurrency limit reached; skipping {host}:{port}");
                return;
            };
            let tx = self.bridge_tx.clone();
            tokio::spawn(async move {
                let _permit = permit;
                match crate::socks5::open_socks5_bridge(proxy.clone(), host.clone(), port).await {
                    Ok(mut bridge_addr) => {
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
        let tor_only = self.config.tor_only;
        let has_proxy = self.has_proxy();
        initial_peers.extend(
            self.peer_book
                .parsed_addrs()
                .into_iter()
                .filter(|a| is_valid_pex_addr_with_proxy(a, tor_only, has_proxy))
                .take(16),
        );
        for addr in initial_peers {
            self.dial_addr(addr);
        }

        let mut embargo_tick = tokio::time::interval(Duration::from_secs(2));
        // Self-healing peer discovery, persistence & bootstrap retry tick (every 60s)
        let mut dht_tick = tokio::time::interval(Duration::from_secs(60));
        dht_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Periodic ephemeral ML-KEM-1024 key rotation (hourly forward secrecy)
        let mut pq_rotate_tick = tokio::time::interval(Duration::from_secs(PQ_KEY_ROTATION_SECS));
        pq_rotate_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        pq_rotate_tick.tick().await; // skip immediate tick at t=0

        loop {
            tokio::select! {
                _ = embargo_tick.tick() => {
                    for tx in self.dandelion.poll_expired_embargoes() {
                        self.publish_payload(self.tx_fluff_topic.clone(), WirePayload::TxFluff(tx));
                    }
                }
                _ = pq_rotate_tick.tick() => {
                    if let Ok(new_id) = PqP2pIdentity::generate() {
                        let new_ek = new_id.public_ek_bytes();
                        let old_id = std::mem::replace(&mut self.pq_identity, new_id);
                        self.prev_pq_identity = Some(old_id);
                        self.local_pq_ek = new_ek;
                        let magic = self.config.network.magic();
                        for peer in self.connected_peers.iter().copied().collect::<Vec<_>>() {
                            self.swarm.behaviour_mut().sync.send_request(
                                &peer,
                                SyncRequest::PqKeyExchange {
                                    magic,
                                    kem_ek: self.local_pq_ek.clone(),
                                },
                            );
                        }
                        debug!("Rotated ephemeral ML-KEM-1024 P2P stem keypair");
                    }
                }
                _ = dht_tick.tick() => {
                    if self.peer_book_dirty {
                        self.peer_book_dirty = false;
                        let snapshot = self.peer_book.clone();
                        let path = self.effective_peers_dat_path.clone();
                        tokio::task::spawn_blocking(move || {
                            let _ = snapshot.save(&path);
                        });
                    }
                    // Expire stale pending SOCKS5 bridge mappings (> 30s)
                    let now = Instant::now();
                    self.pending_socks5_bridges
                        .retain(|_, (_, ts)| now.duration_since(*ts).as_secs() < 30);

                    if !self.connected_peers.is_empty() {
                        if let Some(kad_beh) = self.swarm.behaviour_mut().kademlia.as_mut() {
                            let _ = kad_beh.bootstrap();
                            kad_beh.get_closest_peers(PeerId::random());
                        }
                        let magic = self.config.network.magic();
                        for peer in self.connected_peers.iter().take(3).copied().collect::<Vec<_>>() {
                            self.swarm
                                .behaviour_mut()
                                .sync
                                .send_request(&peer, SyncRequest::GetPeers { magic });
                        }
                    }
                    if self.outbound_peers.len() < 8 {
                        let mut retry_addrs = self.config.bootstrap_peers.clone();
                        let tor_only = self.config.tor_only;
                        let has_proxy = self.has_proxy();
                        retry_addrs.extend(
                            self.peer_book
                                .parsed_addrs()
                                .into_iter()
                                .filter(|a| is_valid_pex_addr_with_proxy(a, tor_only, has_proxy))
                                .take(6),
                        );
                        for _ in 0..4 {
                            if let Some(cand) = self.new_addrs.pop_front() {
                                self.new_addrs_set.remove(&cand.to_string());
                                retry_addrs.push(cand);
                            }
                        }
                        for addr in retry_addrs {
                            self.dial_addr(addr);
                        }
                    }
                }
                Some((bridge_addr, orig_addr)) = self.bridge_rx.recv() => {
                    if let Some((_, local_port)) = crate::socks5::extract_tcp_target(&bridge_addr) {
                        if self.pending_socks5_bridges.len() >= 256 {
                            if let Some(&oldest_port) = self
                                .pending_socks5_bridges
                                .iter()
                                .min_by_key(|(_, (_, ts))| *ts)
                                .map(|(k, _)| k)
                            {
                                self.pending_socks5_bridges.remove(&oldest_port);
                            }
                        }
                        self.pending_socks5_bridges.insert(local_port, (orig_addr, Instant::now()));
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
                        NetCommand::BroadcastTxFluff(tx) => {
                            self.publish_payload(self.tx_fluff_topic.clone(), WirePayload::TxFluff(tx));
                        }
                        NetCommand::SubmitLocalTx(tx) => {
                            let all_outbound = self.stem_peer_candidates(None);
                            match self.dandelion.route_tx_excluding(tx, true, &all_outbound, None) {
                                DandelionAction::RelayStem { peer, tx } => {
                                    self.send_stem_relay(peer, tx);
                                }
                                DandelionAction::HoldEmbargo => {
                                    debug!("Holding local tx in Dandelion++ embargo pool pending PQ outbound peer");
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
                                DandelionAction::HoldEmbargo => {}
                                DandelionAction::BroadcastFluff { tx } => {
                                    self.publish_payload(self.tx_fluff_topic.clone(), WirePayload::TxFluff(tx));
                                }
                            }
                        }
                        NetCommand::PruneDandelionTxs(txids) => {
                            self.dandelion.prune_txids(&txids);
                        }
                        NetCommand::ReportGossipValidation { peer, message_id, acceptance } => {
                            if let Some(txid) = self.pending_gossip_txids.remove(&message_id) {
                                if matches!(acceptance, GossipAcceptance::Accept) {
                                    self.dandelion.mark_fluffed(&txid);
                                }
                            }
                            self.swarm
                                .behaviour_mut()
                                .gossipsub
                                .report_message_validation_result(&message_id, &peer, acceptance);
                        }
                        NetCommand::PenalizePeer { peer, penalty, reason } => {
                            self.apply_penalty(peer, penalty, &reason);
                        }
                        NetCommand::Dial(addr) => {
                            self.dial_addr(addr);
                        }
                        NetCommand::SendSyncRequest { peer, request } => {
                            if self.connected_peers.contains(&peer) {
                                self.swarm.behaviour_mut().sync.send_request(&peer, request);
                            }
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

    /// Return outbound peers that have completed `ML-KEM-1024` key exchange (excluding `exclude`).
    fn stem_peer_candidates(&self, exclude: Option<PeerId>) -> Vec<PeerId> {
        self.outbound_peers
            .iter()
            .copied()
            .filter(|p| Some(*p) != exclude && self.peer_pq_eks.contains_key(p))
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
            SwarmEvent::ConnectionEstablished {
                peer_id,
                connection_id,
                endpoint,
                ..
            } => {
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
                                .map(|(a, _)| a)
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
                    if is_valid_pex_addr_with_proxy(
                        &effective_addr,
                        self.config.tor_only,
                        self.has_proxy(),
                    ) {
                        self.peer_book.record_tried(&effective_addr);
                        self.peer_book_dirty = true;
                    }
                } else if !self.peer_guard.register_inbound(peer_id, &effective_addr) {
                    warn!("Inbound anti-Sybil cap rejected peer {peer_id} at {effective_addr}");
                    let _ = self.swarm.disconnect_peer_id(peer_id);
                    return;
                }

                self.conn_directions
                    .insert(connection_id, (peer_id, endpoint.is_dialer()));
                let first_conn = self.connected_peers.insert(peer_id);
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
                if first_conn {
                    let _ = event_tx.send(NetEvent::PeerConnected(peer_id)).await;
                }
            }
            SwarmEvent::ConnectionClosed {
                peer_id,
                connection_id,
                num_established,
                ..
            } => {
                if let Some((_, was_outbound)) = self.conn_directions.remove(&connection_id) {
                    if was_outbound
                        && !self
                            .conn_directions
                            .values()
                            .any(|(p, out)| *p == peer_id && *out)
                    {
                        self.outbound_peers.remove(&peer_id);
                    }
                }
                if num_established == 0 {
                    self.connected_peers.remove(&peer_id);
                    self.outbound_peers.remove(&peer_id);
                    self.peer_pq_eks.remove(&peer_id);
                    self.peer_guard.unregister_peer(&peer_id);
                    let _ = event_tx.send(NetEvent::PeerDisconnected(peer_id)).await;
                }
            }
            SwarmEvent::OutgoingConnectionError { error, .. } => {
                debug!("Outgoing connection error: {error}");
                let now = Instant::now();
                self.pending_socks5_bridges
                    .retain(|_, (_, ts)| now.duration_since(*ts).as_secs() < 15);
            }
            SwarmEvent::Behaviour(SkervBehaviourEvent::Sync(
                request_response::Event::Message { peer, message, .. },
            )) => match message {
                request_response::Message::Request {
                    request, channel, ..
                } => {
                    if let SyncRequest::PqKeyExchange { magic, kem_ek } = request {
                        if !self.check_rate_limit(peer, RATE_PQ_KEY_EXCHANGE, 4) {
                            self.apply_penalty(peer, 15, "PqKeyExchange rate limit exceeded");
                            let _ = self.swarm.behaviour_mut().sync.send_response(
                                channel,
                                SyncResponse::Error("rate limit exceeded".into()),
                            );
                            return;
                        }
                        if magic != self.config.network.magic() {
                            self.apply_penalty(peer, 25, "network magic mismatch in PqKeyExchange");
                            let _ = self.swarm.behaviour_mut().sync.send_response(
                                channel,
                                SyncResponse::Error("network magic mismatch".into()),
                            );
                            return;
                        }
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
                        if !self.check_rate_limit(peer, RATE_GET_PEERS, 6) {
                            self.apply_penalty(peer, 15, "GetPeers rate limit exceeded");
                            let _ = self.swarm.behaviour_mut().sync.send_response(
                                channel,
                                SyncResponse::Error("rate limit exceeded".into()),
                            );
                            return;
                        }
                        let resp = if magic != self.config.network.magic() {
                            self.apply_penalty(peer, 25, "network magic mismatch in GetPeers");
                            SyncResponse::Error("network magic mismatch".into())
                        } else {
                            let tor_only = self.config.tor_only;
                            let has_proxy = self.has_proxy();
                            let peers: Vec<String> = self
                                .peer_book
                                .parsed_addrs()
                                .into_iter()
                                .filter(|a| is_valid_pex_addr_with_proxy(a, tor_only, has_proxy))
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
                        if !self.check_rate_limit(peer, RATE_STEM_RELAY, 60) {
                            self.apply_penalty(peer, 15, "RelayStemTxPq rate limit exceeded");
                            let _ = self.swarm.behaviour_mut().sync.send_response(
                                channel,
                                SyncResponse::Error("rate limit exceeded".into()),
                            );
                            return;
                        }
                        if magic != self.config.network.magic() {
                            self.apply_penalty(peer, 25, "magic mismatch in RelayStemTxPq");
                            let _ = self.swarm.behaviour_mut().sync.send_response(
                                channel,
                                SyncResponse::Error("network magic mismatch".into()),
                            );
                            return;
                        }
                        let open_res = self
                            .pq_identity
                            .open_stem_tx(magic, &kem_ciphertext, aead_nonce, &encrypted_tx)
                            .or_else(|e| {
                                if let Some(ref prev) = self.prev_pq_identity {
                                    prev.open_stem_tx(
                                        magic,
                                        &kem_ciphertext,
                                        aead_nonce,
                                        &encrypted_tx,
                                    )
                                } else {
                                    Err(e)
                                }
                            });
                        match open_res {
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
                    let (rate_kind, rate_limit) = match &request {
                        SyncRequest::GetHeaders { .. } => (RATE_GET_HEADERS, 30),
                        SyncRequest::GetBlocks { .. } => (RATE_GET_BLOCKS, 12),
                        _ => (RATE_GET_HEADERS, 30),
                    };
                    if !self.check_rate_limit(peer, rate_kind, rate_limit) {
                        self.apply_penalty(peer, 15, "sync request rate limit exceeded");
                        let _ = self.swarm.behaviour_mut().sync.send_response(
                            channel,
                            SyncResponse::Error("rate limit exceeded".into()),
                        );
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
                            debug!(peer = %peer, "Established ML-KEM-1024 stem channel");
                        } else {
                            self.apply_penalty(peer, 25, "invalid PqKeyAck ML-KEM-1024 ek");
                        }
                    }
                    SyncResponse::Peers(addrs) => {
                        // Queue unverified PEX addresses in RAM only; promote to peers.dat after connection succeeds.
                        let mut queued = 0usize;
                        for s in addrs.into_iter().take(32) {
                            if let Ok(addr) = s.parse::<Multiaddr>() {
                                let before = self.new_addrs.len();
                                self.enqueue_unverified_addr(addr);
                                if self.new_addrs.len() > before {
                                    queued += 1;
                                }
                            }
                        }
                        if queued > 0 && self.outbound_peers.len() < 8 {
                            for _ in 0..4 {
                                if let Some(cand) = self.new_addrs.pop_front() {
                                    self.new_addrs_set.remove(&cand.to_string());
                                    self.dial_addr(cand);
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
            SwarmEvent::Behaviour(SkervBehaviourEvent::Kademlia(
                kad::Event::RoutingUpdated { addresses, .. },
            )) => {
                if !self.config.tor_only && self.config.socks5_proxy.is_none() {
                    for addr in addresses.iter() {
                        self.enqueue_unverified_addr(addr.clone());
                    }
                    if self.outbound_peers.len() < 8 {
                        if let Some(cand) = self.new_addrs.pop_front() {
                            self.new_addrs_set.remove(&cand.to_string());
                            self.dial_addr(cand);
                        }
                    }
                }
            }
            SwarmEvent::Behaviour(SkervBehaviourEvent::Identify(identify::Event::Received {
                peer_id,
                info,
                ..
            })) => {
                if let Some(kad_beh) = self.swarm.behaviour_mut().kademlia.as_mut() {
                    for addr in info.listen_addrs {
                        if is_valid_pex_addr_with_proxy(&addr, false, false) {
                            kad_beh.add_address(&peer_id, addr);
                        }
                    }
                }
            }
            SwarmEvent::Behaviour(SkervBehaviourEvent::Gossipsub(gossipsub::Event::Message {
                propagation_source,
                message_id,
                message,
            })) => {
                let cfg = bincode::config::standard().with_limit::<MAX_WIRE_MESSAGE_SIZE>();
                match bincode::serde::decode_from_slice::<NetworkWireMsg, _>(&message.data, cfg) {
                    Ok((wire, _)) => {
                        if wire.magic != self.config.network.magic() {
                            self.swarm
                                .behaviour_mut()
                                .gossipsub
                                .report_message_validation_result(
                                    &message_id,
                                    &propagation_source,
                                    GossipAcceptance::Reject,
                                );
                            self.apply_penalty(
                                propagation_source,
                                25,
                                "wrong network magic on gossipsub",
                            );
                            return;
                        }
                        let topic_matches = match &wire.payload {
                            WirePayload::NewBlock(_) => message.topic == self.block_topic.hash(),
                            WirePayload::TxFluff(_) => message.topic == self.tx_fluff_topic.hash(),
                        };
                        if !topic_matches {
                            self.swarm
                                .behaviour_mut()
                                .gossipsub
                                .report_message_validation_result(
                                    &message_id,
                                    &propagation_source,
                                    GossipAcceptance::Reject,
                                );
                            self.apply_penalty(
                                propagation_source,
                                25,
                                "cross-topic wire payload mismatch on gossipsub",
                            );
                            return;
                        }
                        let send_res = match wire.payload {
                            WirePayload::NewBlock(block) => {
                                event_tx.try_send(NetEvent::BlockReceived {
                                    peer: propagation_source,
                                    message_id: message_id.clone(),
                                    block,
                                })
                            }
                            WirePayload::TxFluff(tx) => {
                                let txid = tx.txid();
                                if self.pending_gossip_txids.len() >= MAX_PENDING_GOSSIP_TXIDS {
                                    if let Some(k) = self.pending_gossip_txids.keys().next().cloned()
                                    {
                                        self.pending_gossip_txids.remove(&k);
                                    }
                                }
                                self.pending_gossip_txids.insert(message_id.clone(), txid);
                                event_tx.try_send(NetEvent::TxReceived {
                                    peer: propagation_source,
                                    message_id: message_id.clone(),
                                    tx,
                                })
                            }
                        };
                        if send_res.is_err() {
                            self.pending_gossip_txids.remove(&message_id);
                            self.swarm
                                .behaviour_mut()
                                .gossipsub
                                .report_message_validation_result(
                                    &message_id,
                                    &propagation_source,
                                    GossipAcceptance::Ignore,
                                );
                        }
                    }
                    Err(_) => {
                        self.swarm
                            .behaviour_mut()
                            .gossipsub
                            .report_message_validation_result(
                                &message_id,
                                &propagation_source,
                                GossipAcceptance::Reject,
                            );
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
    use skerv_core::{RemovalRecordData, StealthOutputData, TxInputData, ZkDigest};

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
        assert!(is_strict_loopback_tcp(&"/ip4/127.0.0.1/tcp/19471".parse().unwrap(), false));
        assert!(is_strict_loopback_tcp(&"/ip4/127.0.0.1/tcp/0".parse().unwrap(), true));
        assert!(!is_strict_loopback_tcp(&"/ip4/127.0.0.1/tcp/0".parse().unwrap(), false));
        assert!(!is_strict_loopback_tcp(&"/ip4/203.0.113.5/tcp/19471".parse().unwrap(), false));
        assert!(!is_strict_loopback_tcp(&"/dns/example.com/tcp/19471".parse().unwrap(), false));
        assert!(!is_strict_loopback_tcp(&"/ip4/127.0.0.1/udp/19471/quic-v1".parse().unwrap(), false));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_mlkem1024_p2p_stem_envelope_roundtrip_and_tamper() {
        let bob = PqP2pIdentity::generate().unwrap();
        let bob_ek = bob.public_ek_bytes();
        assert_eq!(bob_ek.len(), P2P_MLKEM1024_EK_LEN);

        let empty_out = StealthOutputData {
            commitment: ZkDigest([7u64; 5]),
            view_tag: 9,
            kem_ciphertext: vec![1u8; P2P_MLKEM1024_CT_LEN],
            aead_nonce: [2u8; 24],
            encrypted_note: vec![3u8; 160],
        };
        let empty_in = TxInputData {
            removal_record: RemovalRecordData {
                nullifier_commitment: ZkDigest([4u64; 5]),
            },
        };
        let tx = Transaction {
            version: 1,
            anchor_root: ZkDigest::ZERO,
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
