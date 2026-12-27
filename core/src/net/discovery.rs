use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;
use tokio::sync::{watch, Mutex as AsyncMutex};
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::crypto::{encode_hex, IdentityKeyPair};
use crate::error::{Error, Result};
use crate::pairing::qr::hex_to_bytes;

pub const DEFAULT_DISCOVERY_PORT: u16 = 42424;
pub const MDNS_MULTICAST_ADDR: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
pub const MDNS_PORT: u16 = 5353;

const BEACON_PROTOCOL_VERSION: u32 = 1;
const BEACON_TRANSCRIPT_DOMAIN: &[u8] = b"adsinkdns-lan-beacon-v1";
const MAX_BEACON_BYTES: usize = 4096;
const MAX_UDP_RECV_BYTES: usize = 65_536;
const MAX_DISCOVERED_PEERS: usize = 256;
const BEACON_MAX_CLOCK_SKEW_SECS: u64 = 180;

#[derive(Debug, Clone)]
pub struct DiscoveryConfig {
    pub dev_id: String,
    pub dev_name: String,
    pub listen_port: u16,
    pub bind_addr: SocketAddr,
    pub identity: IdentityKeyPair,
    pub enable_mdns: bool,
    pub heartbeat_interval: Duration,
    pub peer_ttl: Duration,
    pub broadcast_targets: Vec<SocketAddr>,
    pub peer_change_notify: Option<Arc<tokio::sync::Notify>>,
}

impl DiscoveryConfig {
    pub fn loopback(
        dev_id: impl Into<String>,
        dev_name: impl Into<String>,
        listen_port: u16,
        identity: &IdentityKeyPair,
    ) -> Self {
        Self {
            dev_id: dev_id.into(),
            dev_name: dev_name.into(),
            listen_port,
            bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            identity: identity.clone(),
            enable_mdns: false,
            heartbeat_interval: Duration::from_secs(2),
            peer_ttl: Duration::from_secs(30),
            broadcast_targets: Vec::new(),
            peer_change_notify: None,
        }
    }

    pub fn lan(
        dev_id: impl Into<String>,
        dev_name: impl Into<String>,
        listen_port: u16,
        identity: &IdentityKeyPair,
    ) -> Self {
        Self {
            dev_id: dev_id.into(),
            dev_name: dev_name.into(),
            listen_port,
            bind_addr: SocketAddr::from((Ipv4Addr::UNSPECIFIED, DEFAULT_DISCOVERY_PORT)),
            identity: identity.clone(),
            enable_mdns: true,
            heartbeat_interval: Duration::from_secs(3),
            peer_ttl: Duration::from_secs(30),
            broadcast_targets: vec![SocketAddr::from((
                Ipv4Addr::BROADCAST,
                DEFAULT_DISCOVERY_PORT,
            ))],
            peer_change_notify: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredPeer {
    pub dev_id: String,
    pub dev_name: String,
    pub ip: IpAddr,
    pub port: u16,
    pub pk_hex: String,
    pub last_seen_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DiscoveryBeacon {
    v: u32,
    dev_id: String,
    dev_name: String,
    listen_port: u16,
    pk_hex: String,
    timestamp: u64,
    nonce_hex: String,
    signature_hex: String,
}

impl DiscoveryBeacon {
    fn build_signed(config: &DiscoveryConfig) -> Self {
        Self::build_signed_with_port(config, config.listen_port)
    }

    fn build_signed_goodbye(config: &DiscoveryConfig) -> Self {
        Self::build_signed_with_port(config, 0)
    }

    fn build_signed_with_port(config: &DiscoveryConfig, listen_port: u16) -> Self {
        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);
        let nonce_hex = encode_hex(&nonce);
        let timestamp = current_unix_secs();
        let pk_hex = config.identity.public_key_hex();

        let mut beacon = Self {
            v: BEACON_PROTOCOL_VERSION,
            dev_id: config.dev_id.clone(),
            dev_name: config.dev_name.clone(),
            listen_port,
            pk_hex,
            timestamp,
            nonce_hex,
            signature_hex: String::new(),
        };
        let transcript = beacon.signing_transcript();
        let sig = config.identity.sign(&transcript);
        beacon.signature_hex = encode_hex(&sig);
        beacon
    }

    fn signing_transcript(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(BEACON_TRANSCRIPT_DOMAIN);
        buf.extend_from_slice(&self.v.to_le_bytes());
        push_len_prefixed(&mut buf, self.dev_id.as_bytes());
        push_len_prefixed(&mut buf, self.dev_name.as_bytes());
        buf.extend_from_slice(&self.listen_port.to_le_bytes());
        push_len_prefixed(&mut buf, self.pk_hex.as_bytes());
        buf.extend_from_slice(&self.timestamp.to_le_bytes());
        push_len_prefixed(&mut buf, self.nonce_hex.as_bytes());
        buf
    }

    fn verify_and_extract(&self, self_pk_hex: &str, now_unix: u64) -> Result<()> {
        if self.v != BEACON_PROTOCOL_VERSION {
            return Err(Error::MalformedPayload(format!(
                "Unsupported beacon version {}",
                self.v
            )));
        }
        if self.dev_id.is_empty() || self.dev_id.len() > 128 || self.dev_name.len() > 128 {
            return Err(Error::MalformedPayload(
                "Invalid beacon device metadata".into(),
            ));
        }
        if self.pk_hex == self_pk_hex {
            return Err(Error::MalformedPayload(
                "Self-originated discovery beacon".into(),
            ));
        }
        let age = now_unix.abs_diff(self.timestamp);
        if age > BEACON_MAX_CLOCK_SKEW_SECS {
            return Err(Error::TokenExpired(format!(
                "Discovery beacon timestamp outside window ({age}s)"
            )));
        }
        let pk_bytes = hex_to_bytes::<32>(&self.pk_hex, "beacon public key")?;
        let sig_bytes = hex_to_bytes::<64>(&self.signature_hex, "beacon signature")?;
        let _nonce = hex_to_bytes::<16>(&self.nonce_hex, "beacon nonce")?;
        let transcript = self.signing_transcript();
        IdentityKeyPair::verify(&pk_bytes, &transcript, &sig_bytes)?;
        Ok(())
    }
}

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    buf.extend_from_slice(bytes);
}

pub struct LanDiscoveryService {
    config: DiscoveryConfig,
    local_addr: SocketAddr,
    socket: Mutex<Option<Arc<UdpSocket>>>,
    peers: Arc<RwLock<HashMap<String, DiscoveredPeer>>>,
    shutdown_tx: watch::Sender<bool>,
    task: AsyncMutex<Option<JoinHandle<()>>>,
}

impl LanDiscoveryService {
    pub async fn bind(config: DiscoveryConfig) -> Result<Self> {
        let socket = UdpSocket::bind(config.bind_addr).await?;
        if !config.broadcast_targets.is_empty()
            || config.enable_mdns
            || config.bind_addr.ip().is_unspecified()
        {
            if let Err(err) = socket.set_broadcast(true) {
                debug!(error = %err, "Failed to enable SO_BROADCAST on discovery socket");
            }
        }
        let local_addr = socket.local_addr()?;
        let socket = Arc::new(socket);

        let mdns_socket = if config.enable_mdns {
            setup_best_effort_mdns().await
        } else {
            None
        };

        let peers = Arc::new(RwLock::new(HashMap::new()));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let bg_socket = Arc::clone(&socket);
        let bg_peers = Arc::clone(&peers);
        let bg_config = config.clone();
        let handle = tokio::spawn(async move {
            run_discovery_loop(bg_config, bg_socket, mdns_socket, bg_peers, shutdown_rx).await;
        });

        debug!(addr = %local_addr, dev_id = %config.dev_id, "LAN discovery service bound");

        Ok(Self {
            config,
            local_addr,
            socket: Mutex::new(Some(socket)),
            peers,
            shutdown_tx,
            task: AsyncMutex::new(Some(handle)),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn announce_to(&self, target: SocketAddr) -> Result<()> {
        let sock = {
            let guard = self.socket.lock().unwrap_or_else(|e| e.into_inner());
            guard.as_ref().map(Arc::clone)
        }
        .ok_or_else(|| Error::Network("Discovery service already shut down".into()))?;

        let beacon = DiscoveryBeacon::build_signed(&self.config);
        let bytes = serde_json::to_vec(&beacon)?;
        sock.send_to(&bytes, target).await?;
        Ok(())
    }

    pub async fn announce_goodbye_to(&self, target: SocketAddr) -> Result<()> {
        let sock = {
            let guard = self.socket.lock().unwrap_or_else(|e| e.into_inner());
            guard.as_ref().map(Arc::clone)
        }
        .ok_or_else(|| Error::Network("Discovery service already shut down".into()))?;

        let beacon = DiscoveryBeacon::build_signed_goodbye(&self.config);
        let bytes = serde_json::to_vec(&beacon)?;
        sock.send_to(&bytes, target).await?;
        Ok(())
    }

    pub fn peers(&self) -> Vec<DiscoveredPeer> {
        let now = current_unix_secs();
        let ttl_secs = self.config.peer_ttl.as_secs();
        let mut guard = self.peers.write().unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, peer| now.saturating_sub(peer.last_seen_unix) <= ttl_secs);
        let mut list: Vec<DiscoveredPeer> = guard.values().cloned().collect();
        list.sort_by(|a, b| {
            a.dev_id
                .cmp(&b.dev_id)
                .then_with(|| a.pk_hex.cmp(&b.pk_hex))
        });
        list
    }

    pub async fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        let handle = {
            let mut guard = self.task.lock().await;
            guard.take()
        };
        if let Some(h) = handle {
            let _ = h.await;
        }
        let sock = {
            let mut guard = self.socket.lock().unwrap_or_else(|e| e.into_inner());
            guard.take()
        };
        if let Some(ref s) = sock {
            let should_broadcast = !self.config.broadcast_targets.is_empty()
                || self.config.enable_mdns
                || self.config.bind_addr.ip().is_unspecified();
            if should_broadcast {
                let goodbye = DiscoveryBeacon::build_signed_goodbye(&self.config);
                if let Ok(bytes) = serde_json::to_vec(&goodbye) {
                    if !self.config.broadcast_targets.is_empty() {
                        for target in &self.config.broadcast_targets {
                            let _ = s.send_to(&bytes, *target).await;
                        }
                    } else {
                        let target =
                            SocketAddr::from((Ipv4Addr::BROADCAST, DEFAULT_DISCOVERY_PORT));
                        let _ = s.send_to(&bytes, target).await;
                    }
                }
            }
        }
    }
}

async fn setup_best_effort_mdns() -> Option<UdpSocket> {
    let bind_addr = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));
    match UdpSocket::bind(bind_addr).await {
        Ok(sock) => {
            if let Err(err) = sock.set_multicast_loop_v4(true) {
                warn!(error = %err, "Failed to configure mDNS multicast loop");
            }
            if let Err(err) = sock.join_multicast_v4(MDNS_MULTICAST_ADDR, Ipv4Addr::UNSPECIFIED) {
                warn!(error = %err, "Best-effort mDNS multicast join failed (continuing UDP discovery)");
            }
            Some(sock)
        }
        Err(err) => {
            warn!(error = %err, "Best-effort mDNS socket bind failed (continuing UDP discovery)");
            None
        }
    }
}

async fn run_discovery_loop(
    config: DiscoveryConfig,
    socket: Arc<UdpSocket>,
    mdns_socket: Option<UdpSocket>,
    peers: Arc<RwLock<HashMap<String, DiscoveredPeer>>>,
    mut shutdown: watch::Receiver<bool>,
) {
    let self_pk_hex = config.identity.public_key_hex();
    let ttl_secs = config.peer_ttl.as_secs();
    let mut recv_buf = [0u8; MAX_UDP_RECV_BYTES];
    let mut mdns_buf = [0u8; MAX_UDP_RECV_BYTES];
    let mut ticker =
        tokio::time::interval(config.heartbeat_interval.max(Duration::from_millis(50)));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    if let Some(ref msock) = mdns_socket {
                        let goodbye = DiscoveryBeacon::build_signed_goodbye(&config);
                        if let Ok(bytes) = serde_json::to_vec(&goodbye) {
                            let target = SocketAddr::from((MDNS_MULTICAST_ADDR, MDNS_PORT));
                            let _ = msock.send_to(&bytes, target).await;
                        }
                    }
                    break;
                }
            }
            _ = ticker.tick() => {
                let now = current_unix_secs();
                let evicted = {
                    let mut guard = peers.write().unwrap_or_else(|e| e.into_inner());
                    let before = guard.len();
                    guard.retain(|_, peer| now.saturating_sub(peer.last_seen_unix) <= ttl_secs);
                    guard.len() != before
                };
                if evicted {
                    if let Some(ref notify) = config.peer_change_notify {
                        notify.notify_waiters();
                    }
                }
                let should_broadcast = !config.broadcast_targets.is_empty()
                    || config.enable_mdns
                    || config.bind_addr.ip().is_unspecified();
                if should_broadcast || mdns_socket.is_some() {
                    let beacon = DiscoveryBeacon::build_signed(&config);
                    if let Ok(bytes) = serde_json::to_vec(&beacon) {
                        if !config.broadcast_targets.is_empty() {
                            for target in &config.broadcast_targets {
                                if let Err(err) = socket.send_to(&bytes, *target).await {
                                    debug!(error = %err, target = %target, "Best-effort broadcast beacon send skipped");
                                }
                            }
                        } else if config.enable_mdns || config.bind_addr.ip().is_unspecified() {
                            let target = SocketAddr::from((Ipv4Addr::BROADCAST, DEFAULT_DISCOVERY_PORT));
                            if let Err(err) = socket.send_to(&bytes, target).await {
                                debug!(error = %err, "Best-effort LAN broadcast beacon send skipped");
                            }
                        }
                        if let Some(ref msock) = mdns_socket {
                            let target = SocketAddr::from((MDNS_MULTICAST_ADDR, MDNS_PORT));
                            if let Err(err) = msock.send_to(&bytes, target).await {
                                debug!(error = %err, "Best-effort mDNS beacon send skipped");
                            }
                        }
                    }
                }
            }
            recv_res = socket.recv_from(&mut recv_buf) => {
                match recv_res {
                    Ok((len, src_addr)) => {
                        if len <= MAX_BEACON_BYTES {
                            let changed = process_incoming_beacon(
                                &recv_buf[..len],
                                src_addr.ip(),
                                &self_pk_hex,
                                ttl_secs,
                                &peers,
                            );
                            if changed {
                                if let Some(ref notify) = config.peer_change_notify {
                                    notify.notify_waiters();
                                }
                            }
                        }
                    }
                    Err(err) if is_nonfatal_udp_recv_err(&err) => {
                        // Windows WSAECONNRESET / WSAEMSGSIZE (10040) / WouldBlock / Interrupted: non-fatal
                        continue;
                    }
                    Err(err) => {
                        warn!(error = %err, "Discovery UDP recv error");
                        break;
                    }
                }
            }
            mdns_res = async {
                match mdns_socket.as_ref() {
                    Some(msock) => msock.recv_from(&mut mdns_buf).await,
                    None => std::future::pending().await,
                }
            } => {
                if let Ok((len, src_addr)) = mdns_res {
                    if len <= MAX_BEACON_BYTES {
                        let changed = process_incoming_beacon(
                            &mdns_buf[..len],
                            src_addr.ip(),
                            &self_pk_hex,
                            ttl_secs,
                            &peers,
                        );
                        if changed {
                            if let Some(ref notify) = config.peer_change_notify {
                                notify.notify_waiters();
                            }
                        }
                    }
                }
            }
        }
    }
}

fn is_nonfatal_udp_recv_err(err: &std::io::Error) -> bool {
    err.raw_os_error() == Some(10040)
        || matches!(
            err.kind(),
            ErrorKind::ConnectionReset | ErrorKind::WouldBlock | ErrorKind::Interrupted
        )
}

fn process_incoming_beacon(
    data: &[u8],
    src_ip: IpAddr,
    self_pk_hex: &str,
    ttl_secs: u64,
    peers: &Arc<RwLock<HashMap<String, DiscoveredPeer>>>,
) -> bool {
    if data.is_empty() || data.len() > MAX_BEACON_BYTES {
        return false;
    }
    let Ok(beacon) = serde_json::from_slice::<DiscoveryBeacon>(data) else {
        return false;
    };
    let now = current_unix_secs();
    if beacon.verify_and_extract(self_pk_hex, now).is_err() {
        return false;
    }

    let pk_key = beacon.pk_hex.clone();
    if beacon.listen_port == 0 {
        let mut guard = peers.write().unwrap_or_else(|e| e.into_inner());
        let before_len = guard.len();
        guard.retain(|_, existing| now.saturating_sub(existing.last_seen_unix) <= ttl_secs);
        let removed = guard.remove(&pk_key).is_some();
        return removed || guard.len() != before_len;
    }

    let peer = DiscoveredPeer {
        dev_id: beacon.dev_id,
        dev_name: beacon.dev_name,
        ip: src_ip,
        port: beacon.listen_port,
        pk_hex: beacon.pk_hex,
        last_seen_unix: now,
    };

    let mut guard = peers.write().unwrap_or_else(|e| e.into_inner());
    let before_len = guard.len();
    guard.retain(|_, existing| now.saturating_sub(existing.last_seen_unix) <= ttl_secs);
    let evicted = guard.len() != before_len;
    if !guard.contains_key(&pk_key) && guard.len() >= MAX_DISCOVERED_PEERS {
        debug!(
            max = MAX_DISCOVERED_PEERS,
            "Discovered peer table full; dropping new beacon"
        );
        return evicted;
    }
    let changed = match guard.get(&pk_key) {
        Some(prev) => {
            prev.dev_id != peer.dev_id
                || prev.dev_name != peer.dev_name
                || prev.ip != peer.ip
                || prev.port != peer.port
        }
        None => true,
    };
    guard.insert(pk_key, peer);
    changed || evicted
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_discovery_signed_beacon_and_spoof_rejection() {
        let id_a = IdentityKeyPair::generate();
        let id_b = IdentityKeyPair::generate();

        let svc_a =
            LanDiscoveryService::bind(DiscoveryConfig::loopback("a", "Alpha", 42001, &id_a))
                .await
                .expect("bind a");
        let svc_b = LanDiscoveryService::bind(DiscoveryConfig::loopback("b", "Beta", 42002, &id_b))
            .await
            .expect("bind b");

        svc_a
            .announce_to(svc_b.local_addr())
            .await
            .expect("announce");
        // Send forged beacon directly
        let raw = UdpSocket::bind("127.0.0.1:0").await.expect("raw");
        raw.send_to(
            br#"{"v":1,"dev_id":"spoof","signature_hex":"00"}"#,
            svc_b.local_addr(),
        )
        .await
        .expect("send spoof");

        tokio::time::sleep(Duration::from_millis(80)).await;
        let peers = svc_b.peers();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].dev_id, "a");
        assert_eq!(peers[0].port, 42001);

        let addr_a = svc_a.local_addr();
        svc_a.shutdown().await;
        svc_b.shutdown().await;

        let rebind = UdpSocket::bind(addr_a).await;
        assert!(rebind.is_ok());
    }

    #[tokio::test]
    async fn test_discovery_oversized_udp_and_dev_id_collision_resilience() {
        let id_legit = IdentityKeyPair::generate();
        let id_attacker = IdentityKeyPair::generate();
        let id_victim = IdentityKeyPair::generate();

        let svc_legit = LanDiscoveryService::bind(DiscoveryConfig::loopback(
            "shared_dev",
            "Legit",
            42101,
            &id_legit,
        ))
        .await
        .expect("bind legit");
        let svc_attacker = LanDiscoveryService::bind(DiscoveryConfig::loopback(
            "shared_dev",
            "Attacker",
            49999,
            &id_attacker,
        ))
        .await
        .expect("bind attacker");
        let svc_victim = LanDiscoveryService::bind(DiscoveryConfig::loopback(
            "victim", "Victim", 42102, &id_victim,
        ))
        .await
        .expect("bind victim");

        // Send oversized UDP datagrams (5000B and 65507B) before valid announcements
        let raw = UdpSocket::bind("127.0.0.1:0").await.expect("raw");
        raw.send_to(&vec![0x41u8; 5000], svc_victim.local_addr())
            .await
            .expect("send 5000");
        tokio::time::sleep(Duration::from_millis(20)).await;
        raw.send_to(&vec![0x42u8; 65_507], svc_victim.local_addr())
            .await
            .expect("send 65507");
        tokio::time::sleep(Duration::from_millis(20)).await;

        svc_legit
            .announce_to(svc_victim.local_addr())
            .await
            .expect("legit announce");
        tokio::time::sleep(Duration::from_millis(60)).await;

        svc_attacker
            .announce_to(svc_victim.local_addr())
            .await
            .expect("attacker announce");
        tokio::time::sleep(Duration::from_millis(60)).await;

        let peers = svc_victim.peers();
        assert_eq!(
            peers.len(),
            2,
            "colliding dev_id must not overwrite legit peer"
        );
        let legit_entry = peers
            .iter()
            .find(|p| p.pk_hex == id_legit.public_key_hex())
            .expect("legit peer preserved");
        assert_eq!(legit_entry.port, 42101);

        svc_legit.shutdown().await;
        svc_attacker.shutdown().await;
        svc_victim.shutdown().await;
    }

    #[tokio::test]
    async fn test_discovery_passive_tick_broadcast_and_peer_cap() {
        let id_a = IdentityKeyPair::generate();
        let id_b = IdentityKeyPair::generate();

        let lan_cfg = DiscoveryConfig::lan("lan_dev", "LAN", 42222, &id_a);
        assert_eq!(
            lan_cfg.bind_addr,
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, DEFAULT_DISCOVERY_PORT))
        );
        assert!(lan_cfg.enable_mdns);
        assert_eq!(
            lan_cfg.broadcast_targets,
            vec![SocketAddr::from((
                Ipv4Addr::BROADCAST,
                DEFAULT_DISCOVERY_PORT
            ))]
        );

        let svc_b = LanDiscoveryService::bind(DiscoveryConfig::loopback("b", "Beta", 42202, &id_b))
            .await
            .expect("bind b");

        let mut cfg_a = DiscoveryConfig::loopback("a", "Alpha", 42201, &id_a);
        cfg_a.heartbeat_interval = Duration::from_millis(50);
        cfg_a.broadcast_targets = vec![svc_b.local_addr()];
        let svc_a = LanDiscoveryService::bind(cfg_a).await.expect("bind a");

        tokio::time::sleep(Duration::from_millis(120)).await;
        let peers_b = svc_b.peers();
        assert_eq!(peers_b.len(), 1);
        assert_eq!(peers_b[0].pk_hex, id_a.public_key_hex());

        svc_a.shutdown().await;
        svc_b.shutdown().await;

        // Verify peer map cap (MAX_DISCOVERED_PEERS = 256)
        let peers_map: Arc<RwLock<HashMap<String, DiscoveredPeer>>> =
            Arc::new(RwLock::new(HashMap::new()));
        let victim_pk = IdentityKeyPair::generate().public_key_hex();
        for i in 0..260usize {
            let sender_id = IdentityKeyPair::generate();
            let cfg = DiscoveryConfig::loopback(
                format!("flood_{i}"),
                format!("Flood {i}"),
                40000 + (i as u16),
                &sender_id,
            );
            let beacon = DiscoveryBeacon::build_signed(&cfg);
            let bytes = serde_json::to_vec(&beacon).expect("serialize");
            process_incoming_beacon(
                &bytes,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                &victim_pk,
                30,
                &peers_map,
            );
        }
        let guard = peers_map.read().expect("read");
        assert_eq!(guard.len(), MAX_DISCOVERED_PEERS);
    }

    #[tokio::test]
    async fn test_discovery_peer_change_notify_fires_reactively() {
        let id_a = IdentityKeyPair::generate();
        let id_b = IdentityKeyPair::generate();
        let notify = Arc::new(tokio::sync::Notify::new());

        let mut cfg_b = DiscoveryConfig::loopback("b", "Beta", 42302, &id_b);
        cfg_b.peer_change_notify = Some(Arc::clone(&notify));
        let svc_b = LanDiscoveryService::bind(cfg_b).await.expect("bind b");

        let svc_a =
            LanDiscoveryService::bind(DiscoveryConfig::loopback("a", "Alpha", 42301, &id_a))
                .await
                .expect("bind a");

        let wait_fut = notify.notified();
        tokio::pin!(wait_fut);
        wait_fut.as_mut().enable();

        svc_a
            .announce_to(svc_b.local_addr())
            .await
            .expect("announce");
        tokio::time::timeout(Duration::from_secs(2), wait_fut)
            .await
            .expect("peer_change_notify must wake immediately on new peer beacon");

        let peers = svc_b.peers();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].dev_id, "a");

        svc_a.shutdown().await;
        svc_b.shutdown().await;
    }

    #[tokio::test]
    async fn test_discovery_peer_change_notify_fires_on_rotated_identity_same_ip() {
        let id_old = IdentityKeyPair::generate();
        let id_new = IdentityKeyPair::generate();
        let id_admin = IdentityKeyPair::generate();
        let notify = Arc::new(tokio::sync::Notify::new());

        let mut cfg_admin = DiscoveryConfig::loopback("admin", "Admin-PC", 42310, &id_admin);
        cfg_admin.peer_change_notify = Some(Arc::clone(&notify));
        let svc_admin = LanDiscoveryService::bind(cfg_admin)
            .await
            .expect("bind admin");

        let svc_phone_old = LanDiscoveryService::bind(DiscoveryConfig::loopback(
            "phone-old",
            "Phone",
            42311,
            &id_old,
        ))
        .await
        .expect("bind phone old");

        let wait_first = notify.notified();
        tokio::pin!(wait_first);
        wait_first.as_mut().enable();
        svc_phone_old
            .announce_to(svc_admin.local_addr())
            .await
            .expect("announce old");
        tokio::time::timeout(Duration::from_secs(2), wait_first)
            .await
            .expect("notify must fire for initial phone beacon");
        svc_phone_old.shutdown().await;

        // Simulate Reset App: same loopback IP, new dev_id + new cryptographic key
        let svc_phone_new = LanDiscoveryService::bind(DiscoveryConfig::loopback(
            "phone-new",
            "Phone",
            42312,
            &id_new,
        ))
        .await
        .expect("bind phone new");

        let wait_rotated = notify.notified();
        tokio::pin!(wait_rotated);
        wait_rotated.as_mut().enable();
        svc_phone_new
            .announce_to(svc_admin.local_addr())
            .await
            .expect("announce rotated");
        tokio::time::timeout(Duration::from_secs(2), wait_rotated)
            .await
            .expect("notify must fire when reset phone announces rotated identity");

        let peers = svc_admin.peers();
        assert!(
            peers.iter().any(|p| p.dev_id == "phone-new"),
            "rotated phone identity must be present in discovered peers"
        );

        svc_phone_new.shutdown().await;
        svc_admin.shutdown().await;
    }

    #[tokio::test]
    async fn test_discovery_goodbye_beacon_evicts_peer_immediately() {
        let id_admin = IdentityKeyPair::generate();
        let id_phone = IdentityKeyPair::generate();
        let notify = Arc::new(tokio::sync::Notify::new());

        let mut admin_cfg = DiscoveryConfig::loopback("admin", "Admin-PC", 42400, &id_admin);
        admin_cfg.peer_change_notify = Some(Arc::clone(&notify));
        let svc_admin = LanDiscoveryService::bind(admin_cfg)
            .await
            .expect("bind admin");

        let mut phone_cfg = DiscoveryConfig::loopback("phone", "Phone", 42401, &id_phone);
        phone_cfg.broadcast_targets = vec![svc_admin.local_addr()];
        let svc_phone = LanDiscoveryService::bind(phone_cfg)
            .await
            .expect("bind phone");

        let wait_online = notify.notified();
        tokio::pin!(wait_online);
        wait_online.as_mut().enable();
        svc_phone
            .announce_to(svc_admin.local_addr())
            .await
            .expect("announce online");
        tokio::time::timeout(Duration::from_secs(2), wait_online)
            .await
            .expect("admin notified of online phone");
        assert_eq!(svc_admin.peers().len(), 1);

        // Shutdown broadcasts signed goodbye (listen_port == 0) -> immediate eviction
        let wait_offline = notify.notified();
        tokio::pin!(wait_offline);
        wait_offline.as_mut().enable();
        svc_phone.shutdown().await;
        tokio::time::timeout(Duration::from_secs(2), wait_offline)
            .await
            .expect("admin notified immediately when phone shuts down");
        assert!(
            svc_admin.peers().is_empty(),
            "phone must be evicted immediately on signed goodbye beacon"
        );

        svc_admin.shutdown().await;
    }
}
