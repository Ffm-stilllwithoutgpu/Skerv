//! Genuine RFC 1928 SOCKS5 / Tor `.onion` tunnel bridge for `libp2p` TCP+Noise+Yamux.
//!
//! When `--proxy <host:port>` (e.g. `127.0.0.1:9050`) is configured, outbound dials to
//! `.onion`, `.i2p`, or remote IPv4/DNS peers are routed strictly through the SOCKS5 proxy
//! (remote DNS resolution, zero local DNS leaks), bridged to an ephemeral `127.0.0.1`
//! socket that `libp2p` wraps in Noise + Yamux.

use libp2p::{multiaddr::Protocol, Multiaddr};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::copy_bidirectional;
use tokio::net::TcpListener;
use tokio_socks::tcp::Socks5Stream;
use tracing::{debug, warn};

/// Extract `(host, port)` from an unambiguous single-network-layer TCP `Multiaddr`
/// (supports IPv4, IPv6, DNS, `.onion`, `/onion3/`). Rejects crafted multi-protocol addresses.
pub fn extract_tcp_target(addr: &Multiaddr) -> Option<(String, u16)> {
    let mut host: Option<String> = None;
    let mut port: Option<u16> = None;
    let mut net_count: usize = 0;
    let mut port_count: usize = 0;

    for proto in addr.iter() {
        match proto {
            Protocol::Ip4(ip) => {
                net_count += 1;
                host = Some(ip.to_string());
            }
            Protocol::Ip6(ip) => {
                net_count += 1;
                host = Some(ip.to_string());
            }
            Protocol::Dns(name) | Protocol::Dns4(name) | Protocol::Dns6(name) => {
                net_count += 1;
                host = Some(name.into_owned());
            }
            Protocol::Onion3(_) => {
                net_count += 1;
                port_count += 1;
                let s = proto.to_string();
                let rest = s.strip_prefix("/onion3/")?;
                let (b32, p_str) = rest.split_once(':')?;
                let p = p_str.parse::<u16>().ok()?;
                if p == 0 {
                    return None;
                }
                host = Some(format!("{b32}.onion"));
                port = Some(p);
            }
            Protocol::Tcp(p) => {
                if p == 0 {
                    return None;
                }
                port_count += 1;
                port = Some(p);
            }
            Protocol::P2p(_) => {}
            _ => return None,
        }
    }

    if net_count != 1 || port_count != 1 {
        return None;
    }
    Some((host?, port?))
}

/// Open a real SOCKS5 tunnel through numeric `proxy_addr` (zero local DNS resolution) to
/// `(target_host, target_port)` with a strict 15-second connect timeout and return a local
/// loopback `Multiaddr` (`/ip4/127.0.0.1/tcp/<ephemeral>`) for `libp2p` TCP + Noise + Yamux.
pub async fn open_socks5_bridge(
    proxy_addr: String,
    target_host: String,
    target_port: u16,
) -> std::io::Result<Multiaddr> {
    let proxy_sock: SocketAddr = proxy_addr.parse().map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("SOCKS5 proxy address '{proxy_addr}' must be a numeric ip:port (e.g. 127.0.0.1:9050)"),
        )
    })?;
    // Enforce strict 15-second timeout so a dead .onion or hung proxy can NEVER stall the swarm!
    let mut upstream = tokio::time::timeout(
        Duration::from_secs(15),
        Socks5Stream::connect(proxy_sock, (target_host.as_str(), target_port)),
    )
    .await
    .map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("SOCKS5 connect timed out for {target_host}:{target_port}"),
        )
    })?
    .map_err(|e| std::io::Error::new(std::io::ErrorKind::ConnectionRefused, e.to_string()))?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let local_port = listener.local_addr()?.port();

    tokio::spawn(async move {
        match tokio::time::timeout(Duration::from_secs(15), listener.accept()).await {
            Ok(Ok((mut local_stream, _))) => {
                debug!("SOCKS5 bridge active for {target_host}:{target_port}");
                if let Err(e) = copy_bidirectional(&mut local_stream, &mut upstream).await {
                    debug!("SOCKS5 bridge closed ({target_host}:{target_port}): {e}");
                }
            }
            Ok(Err(e)) => warn!("SOCKS5 local bridge accept failed: {e}"),
            Err(_) => debug!("SOCKS5 local bridge timed out waiting for libp2p dial ({target_host}:{target_port})"),
        }
    });

    let bridge_addr: Multiaddr = format!("/ip4/127.0.0.1/tcp/{local_port}")
        .parse()
        .map_err(|e: libp2p::multiaddr::Error| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    Ok(bridge_addr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn test_real_rfc1928_socks5_onion_handshake() {
        // Spin up a minimal RFC 1928 SOCKS5 mock proxy on 127.0.0.1:0
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap().to_string();

        let server_task = tokio::spawn(async move {
            let (mut sock, _) = proxy.accept().await.unwrap();
            // 1. Greeting: VER=5, NMETHODS=1, METHOD=0 (no auth)
            let mut hdr = [0u8; 3];
            sock.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr[0], 0x05);
            sock.write_all(&[0x05, 0x00]).await.unwrap();

            // 2. CONNECT request: VER=5, CMD=1, RSV=0, ATYP=3 (domain)
            let mut req = [0u8; 5];
            sock.read_exact(&mut req).await.unwrap();
            assert_eq!(req[0], 0x05);
            assert_eq!(req[1], 0x01);
            assert_eq!(req[3], 0x03); // Domain name (prevents DNS leak!)
            let domain_len = req[4] as usize;
            let mut domain_and_port = vec![0u8; domain_len + 2];
            sock.read_exact(&mut domain_and_port).await.unwrap();
            let domain = String::from_utf8(domain_and_port[..domain_len].to_vec()).unwrap();
            assert_eq!(domain, "skervhiddenservice.onion");

            // Reply: success (0x00)
            sock.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();

            // Echo one payload through the SOCKS5 tunnel
            let mut buf = [0u8; 4];
            sock.read_exact(&mut buf).await.unwrap();
            sock.write_all(&buf).await.unwrap();
        });

        let onion_addr: Multiaddr = "/dns/skervhiddenservice.onion/tcp/19471".parse().unwrap();
        let (host, port) = extract_tcp_target(&onion_addr).unwrap();
        let local_bridge = open_socks5_bridge(proxy_addr, host, port).await.unwrap();
        let (_, local_port) = extract_tcp_target(&local_bridge).unwrap();

        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", local_port))
            .await
            .unwrap();
        client.write_all(b"SKRV").await.unwrap();
        let mut reply = [0u8; 4];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"SKRV");

        server_task.await.unwrap();
    }
}
