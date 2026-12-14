//! Privacy-preserving, cryptographically signed local network node discovery
//! (`239.255.87.87:18787` UDP multicast).
//!
//! Broadcasts only non-sensitive identity metadata (`node_id`, `alias`, `os`, `arch`, `port`,
//! and `Ed25519` public key + fingerprint) — never exposing workspace names or filesystem paths.
//! Every beacon is signed with the node's static `Ed25519` identity key (`±60s` replay window) so
//! attackers on the local network cannot spoof or hijack peer entries. Discovered peers must still
//! complete the full `X25519` + `Ed25519` E2EE handshake and 6-digit SAS Node Pairing Airlock.

use crate::cluster::crypto::{
    NodeIdentity, compute_pubkey_fingerprint, decode_fixed_32_b64, push_length_prefixed_str,
    verify_ed25519_b64,
};
use crate::config::enumerate_lan_ipv4_interfaces;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::{broadcast, mpsc};

pub(crate) const MULTICAST_GROUP: Ipv4Addr = Ipv4Addr::new(239, 255, 87, 87);
pub(crate) const DISCOVERY_PORT: u16 = 18787;
const BEACON_MAGIC: &str = "waldo-lan-v2";
const BEACON_MAX_SKEW_SECS: i64 = 60;
const ANNOUNCE_INTERVAL: Duration = Duration::from_secs(8);
const PEER_STALE_TTL: Duration = Duration::from_secs(30);
const MAX_TRACKED_LAN_PEERS: usize = 64;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LanBeaconPacket {
    magic: String,
    kind: String, // "announce" | "probe"
    instance_id: String,
    node_id: String,
    alias: String,
    http_port: u16,
    os: String,
    arch: String,
    version: String,
    pubkey_b64: String,
    pubkey_fp: String,
    accept_workers: bool,
    timestamp_unix: i64,
    signature_b64: String,
}

#[allow(clippy::too_many_arguments)]
fn build_beacon_signing_payload(
    magic: &str,
    kind: &str,
    instance_id: &str,
    node_id: &str,
    alias: &str,
    http_port: u16,
    os: &str,
    arch: &str,
    version: &str,
    pubkey_b64: &str,
    pubkey_fp: &str,
    accept_workers: bool,
    timestamp_unix: i64,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(b"waldo-lan-beacon-sig-v2\0");
    push_length_prefixed_str(&mut buf, magic);
    push_length_prefixed_str(&mut buf, kind);
    push_length_prefixed_str(&mut buf, instance_id);
    push_length_prefixed_str(&mut buf, node_id);
    push_length_prefixed_str(&mut buf, alias);
    buf.extend_from_slice(&http_port.to_be_bytes());
    push_length_prefixed_str(&mut buf, os);
    push_length_prefixed_str(&mut buf, arch);
    push_length_prefixed_str(&mut buf, version);
    push_length_prefixed_str(&mut buf, pubkey_b64);
    push_length_prefixed_str(&mut buf, pubkey_fp);
    buf.push(u8::from(accept_workers));
    buf.extend_from_slice(&timestamp_unix.to_be_bytes());
    buf
}

fn verify_beacon_packet(pkt: &LanBeaconPacket) -> bool {
    if pkt.magic != BEACON_MAGIC || pkt.http_port == 0 {
        return false;
    }
    if pkt.kind != "announce" && pkt.kind != "probe" {
        return false;
    }
    let now = Utc::now().timestamp();
    if (now - pkt.timestamp_unix).abs() > BEACON_MAX_SKEW_SECS {
        return false;
    }
    let Ok(pub_bytes) = decode_fixed_32_b64(&pkt.pubkey_b64, "beacon pubkey") else {
        return false;
    };
    if compute_pubkey_fingerprint(&pub_bytes) != pkt.pubkey_fp {
        return false;
    }
    let payload = build_beacon_signing_payload(
        &pkt.magic,
        &pkt.kind,
        &pkt.instance_id,
        &pkt.node_id,
        &pkt.alias,
        pkt.http_port,
        &pkt.os,
        &pkt.arch,
        &pkt.version,
        &pkt.pubkey_b64,
        &pkt.pubkey_fp,
        pkt.accept_workers,
        pkt.timestamp_unix,
    );
    verify_ed25519_b64(&pkt.pubkey_b64, &payload, &pkt.signature_b64).is_ok()
}

#[derive(Debug, Clone)]
pub struct DiscoveredLanPeer {
    pub instance_id: String,
    pub node_id: String,
    pub alias: String,
    pub ip: String,
    pub http_port: u16,
    pub os: String,
    pub arch: String,
    pub version: String,
    pub pubkey_b64: String,
    pub pubkey_fp: String,
    pub accept_workers: bool,
    pub last_seen: Instant,
}

impl DiscoveredLanPeer {
    pub fn endpoint_host_port(&self) -> String {
        format!("{}:{}", self.ip, self.http_port)
    }

    pub fn tunnel_ws_url(&self) -> String {
        format!("ws://{}:{}/cluster/tunnel", self.ip, self.http_port)
    }

    pub fn knock_http_url(&self) -> String {
        format!("http://{}:{}/cluster/lan-knock", self.ip, self.http_port)
    }
}

#[derive(Clone)]
pub struct LocalBeaconInfo {
    pub instance_id: String,
    pub node_id: String,
    pub alias: String,
    pub http_port: u16,
    pub identity: Arc<NodeIdentity>,
    pub accept_workers: bool,
}

pub struct LanDiscoveryService {
    local_alias: Arc<RwLock<String>>,
    peers: Arc<RwLock<HashMap<String, DiscoveredLanPeer>>>,
    probe_tx: mpsc::Sender<()>,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

impl LanDiscoveryService {
    pub fn spawn(local: LocalBeaconInfo, notify_tx: broadcast::Sender<()>) -> Option<Self> {
        let lan_ifaces = enumerate_lan_ipv4_interfaces();
        let std_rx_sock = build_multicast_rx_socket(&lan_ifaces).ok()?;
        let rx_udp = Arc::new(UdpSocket::from_std(std_rx_sock).ok()?);

        // Bind dedicated per-interface multicast sender sockets so physical Wi-Fi/Ethernet NICs
        // always transmit announces/probes even if `docker0` or `tailscale0` owns default route.
        let mut tx_sockets: Vec<Arc<UdpSocket>> = Vec::new();
        for iface_ip in &lan_ifaces {
            if let Ok(std_tx) = build_multicast_tx_socket(*iface_ip)
                && let Ok(async_tx) = UdpSocket::from_std(std_tx)
            {
                tx_sockets.push(Arc::new(async_tx));
            }
        }
        if tx_sockets.is_empty() {
            tx_sockets.push(rx_udp.clone());
        }

        let local_alias = Arc::new(RwLock::new(local.alias.clone()));
        let local_alias_bg = local_alias.clone();
        let peers: Arc<RwLock<HashMap<String, DiscoveredLanPeer>>> =
            Arc::new(RwLock::new(HashMap::new()));
        let (probe_tx, mut probe_rx) = mpsc::channel::<()>(8);
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();

        let peers_bg = peers.clone();
        let target_addr = SocketAddr::V4(SocketAddrV4::new(MULTICAST_GROUP, DISCOVERY_PORT));

        tokio::spawn(async move {
            let make_signed_packet = |kind: &str| -> Option<Vec<u8>> {
                let current_alias = local_alias_bg
                    .read()
                    .ok()
                    .map(|g| g.clone())
                    .unwrap_or_else(|| local.alias.clone());
                let ts = Utc::now().timestamp();
                let os = std::env::consts::OS.to_string();
                let arch = std::env::consts::ARCH.to_string();
                let version = env!("CARGO_PKG_VERSION").to_string();
                let pubkey_b64 = local.identity.pubkey_b64().to_string();
                let pubkey_fp = local.identity.fingerprint().to_string();
                let payload = build_beacon_signing_payload(
                    BEACON_MAGIC,
                    kind,
                    &local.instance_id,
                    &local.node_id,
                    &current_alias,
                    local.http_port,
                    &os,
                    &arch,
                    &version,
                    &pubkey_b64,
                    &pubkey_fp,
                    local.accept_workers,
                    ts,
                );
                let signature_b64 = local.identity.sign_b64(&payload);
                serde_json::to_vec(&LanBeaconPacket {
                    magic: BEACON_MAGIC.to_string(),
                    kind: kind.to_string(),
                    instance_id: local.instance_id.clone(),
                    node_id: local.node_id.clone(),
                    alias: current_alias,
                    http_port: local.http_port,
                    os,
                    arch,
                    version,
                    pubkey_b64,
                    pubkey_fp,
                    accept_workers: local.accept_workers,
                    timestamp_unix: ts,
                    signature_b64,
                })
                .ok()
            };

            let broadcast_packet = |pkt: Vec<u8>, sockets: Vec<Arc<UdpSocket>>| async move {
                for sock in sockets {
                    let _ = sock.send_to(&pkt, target_addr).await;
                }
            };

            if let Some(pkt) = make_signed_packet("probe") {
                broadcast_packet(pkt, tx_sockets.clone()).await;
            }

            let mut ticker = tokio::time::interval(ANNOUNCE_INTERVAL);
            let mut buf = [0u8; 4096];

            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => {
                        break;
                    }
                    Some(()) = probe_rx.recv() => {
                        if let Some(pkt) = make_signed_packet("probe") {
                            broadcast_packet(pkt, tx_sockets.clone()).await;
                        }
                    }
                    _ = ticker.tick() => {
                        if let Some(pkt) = make_signed_packet("announce") {
                            broadcast_packet(pkt, tx_sockets.clone()).await;
                        }
                        let mut changed = false;
                        if let Ok(mut map) = peers_bg.write() {
                            let before = map.len();
                            map.retain(|_, p| p.last_seen.elapsed() < PEER_STALE_TTL);
                            changed = map.len() != before;
                        }
                        if changed {
                            let _ = notify_tx.send(());
                        }
                    }
                    recv_res = rx_udp.recv_from(&mut buf) => {
                        let Ok((len, src_addr)) = recv_res else {
                            continue;
                        };
                        let Ok(pkt) = serde_json::from_slice::<LanBeaconPacket>(&buf[..len]) else {
                            continue;
                        };
                        if pkt.instance_id == local.instance_id
                            || pkt.pubkey_b64 == local.identity.pubkey_b64()
                            || !verify_beacon_packet(&pkt)
                        {
                            continue;
                        }

                        if pkt.kind == "probe"
                            && let Some(reply) = make_signed_packet("announce")
                        {
                            broadcast_packet(reply, tx_sockets.clone()).await;
                        }

                        let ip_str = src_addr.ip().to_string();
                        let peer = DiscoveredLanPeer {
                            instance_id: pkt.instance_id.clone(),
                            node_id: pkt.node_id,
                            alias: pkt.alias,
                            ip: ip_str,
                            http_port: pkt.http_port,
                            os: pkt.os,
                            arch: pkt.arch,
                            version: pkt.version,
                            pubkey_b64: pkt.pubkey_b64.clone(),
                            pubkey_fp: pkt.pubkey_fp,
                            accept_workers: pkt.accept_workers,
                            last_seen: Instant::now(),
                        };

                        let mut is_new_or_changed = false;
                        if let Ok(mut map) = peers_bg.write() {
                            map.retain(|_, p| p.last_seen.elapsed() < PEER_STALE_TTL);
                            if map.len() < MAX_TRACKED_LAN_PEERS || map.contains_key(&pkt.pubkey_b64) {
                                is_new_or_changed = match map.get(&pkt.pubkey_b64) {
                                    Some(existing) => {
                                        existing.alias != peer.alias
                                            || existing.ip != peer.ip
                                            || existing.http_port != peer.http_port
                                    }
                                    None => true,
                                };
                                map.insert(pkt.pubkey_b64, peer);
                            }
                        }
                        if is_new_or_changed {
                            let _ = notify_tx.send(());
                        }
                    }
                }
            }
        });

        Some(Self {
            local_alias,
            peers,
            probe_tx,
            shutdown_tx: Some(shutdown_tx),
        })
    }

    pub fn update_local_alias(&self, alias: &str) {
        let mut changed = false;
        if let Ok(mut guard) = self.local_alias.write()
            && *guard != alias
        {
            *guard = alias.to_string();
            changed = true;
        }
        if changed {
            self.trigger_probe();
        }
    }

    pub fn trigger_probe(&self) {
        let _ = self.probe_tx.try_send(());
    }

    pub fn snapshot(&self) -> Vec<DiscoveredLanPeer> {
        let Ok(mut map) = self.peers.write() else {
            return Vec::new();
        };
        map.retain(|_, p| p.last_seen.elapsed() < PEER_STALE_TTL);
        let mut list: Vec<DiscoveredLanPeer> = map.values().cloned().collect();
        list.sort_by_key(|a| a.alias.to_lowercase());
        list
    }

    pub fn stop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl Drop for LanDiscoveryService {
    fn drop(&mut self) {
        self.stop();
    }
}

fn build_multicast_rx_socket(lan_ifaces: &[Ipv4Addr]) -> std::io::Result<std::net::UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    #[cfg(all(unix, not(target_os = "solaris"), not(target_os = "illumos")))]
    {
        let _ = socket.set_reuse_port(true);
    }
    let bind_addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, DISCOVERY_PORT);
    socket.bind(&bind_addr.into())?;

    let mut joined_any = false;
    for iface_ip in lan_ifaces {
        if socket.join_multicast_v4(&MULTICAST_GROUP, iface_ip).is_ok() {
            joined_any = true;
        }
    }
    if !joined_any {
        socket.join_multicast_v4(&MULTICAST_GROUP, &Ipv4Addr::UNSPECIFIED)?;
    }

    let _ = socket.set_multicast_loop_v4(true);
    let _ = socket.set_multicast_ttl_v4(2);
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}

fn build_multicast_tx_socket(iface_ip: Ipv4Addr) -> std::io::Result<std::net::UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    let bind_addr = SocketAddrV4::new(iface_ip, 0);
    socket.bind(&bind_addr.into())?;
    socket.set_multicast_if_v4(&iface_ip)?;
    let _ = socket.set_multicast_loop_v4(true);
    let _ = socket.set_multicast_ttl_v4(2);
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_lan_beacon_rejects_pubkey_or_alias_forgery_and_stale_timestamps() {
        let (real_id, _) = NodeIdentity::from_pkcs8_b64_or_generate(None).unwrap();
        let (attacker_id, _) = NodeIdentity::from_pkcs8_b64_or_generate(None).unwrap();
        let ts = Utc::now().timestamp();

        let payload = build_beacon_signing_payload(
            BEACON_MAGIC,
            "announce",
            "inst-1",
            "workstation",
            "Real-Node",
            8787,
            "linux",
            "x86_64",
            "0.1.5",
            real_id.pubkey_b64(),
            real_id.fingerprint(),
            true,
            ts,
        );
        let valid_pkt = LanBeaconPacket {
            magic: BEACON_MAGIC.to_string(),
            kind: "announce".to_string(),
            instance_id: "inst-1".to_string(),
            node_id: "workstation".to_string(),
            alias: "Real-Node".to_string(),
            http_port: 8787,
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
            version: "0.1.5".to_string(),
            pubkey_b64: real_id.pubkey_b64().to_string(),
            pubkey_fp: real_id.fingerprint().to_string(),
            accept_workers: true,
            timestamp_unix: ts,
            signature_b64: real_id.sign_b64(&payload),
        };
        assert!(verify_beacon_packet(&valid_pkt));

        // Forging alias or port invalidates signature
        let mut tampered_port = valid_pkt.clone();
        tampered_port.http_port = 9999;
        assert!(!verify_beacon_packet(&tampered_port));

        // Signing with attacker key while claiming victim's pubkey_b64 fails verification
        let mut hijacked = valid_pkt.clone();
        hijacked.signature_b64 = attacker_id.sign_b64(&payload);
        assert!(!verify_beacon_packet(&hijacked));

        // Stale replay outside ±60s fails verification
        let mut expired = valid_pkt;
        expired.timestamp_unix = ts - 120;
        assert!(!verify_beacon_packet(&expired));
    }
}
