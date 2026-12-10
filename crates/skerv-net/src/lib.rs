//! Dual-transport P2P networking (`libp2p` QUIC + TCP/Noise/Yamux for Tor/I2P),
//! Headers-First IBD Sync (`request-response`), Dandelion++ transaction relay,
//! Kademlia DHT, `peers.dat` persistence, and Anti-Eclipse.

pub mod anti_eclipse;
pub mod dandelion;
pub mod peers;
pub mod socks5;
pub mod swarm;

pub use anti_eclipse::{PeerClass, PeerGuard, PeerScorer};
pub use dandelion::{DandelionAction, DandelionRouter, StemEntry};
pub use peers::PeerBook;
pub use swarm::{
    NetCommand, NetConfig, NetEvent, NetworkWireMsg, SkervNetwork, SyncRequest, SyncResponse,
};
pub use libp2p::{request_response::ResponseChannel, Multiaddr, PeerId};
