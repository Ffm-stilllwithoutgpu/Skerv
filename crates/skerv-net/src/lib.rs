//! Dual-transport P2P networking (`libp2p` QUIC + TCP/Noise/Yamux for Tor/I2P),
//! headers-first sync (`request-response`), Dandelion++ relay, Kademlia DHT,
//! verified peer persistence (`peers.dat`), and connection/rate limiting.

pub mod anti_eclipse;
pub mod dandelion;
pub mod peers;
pub mod socks5;
pub mod swarm;

pub use anti_eclipse::{PeerClass, PeerGuard, PeerScorer};
pub use dandelion::{DandelionAction, DandelionRouter, StemEntry};
pub use libp2p::{request_response::ResponseChannel, Multiaddr, PeerId};
pub use peers::PeerBook;
pub use swarm::{
    GossipAcceptance, GossipMessageId, NetCommand, NetConfig, NetEvent, NetworkWireMsg,
    SkervNetwork, SyncRequest, SyncResponse,
};
