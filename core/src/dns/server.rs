use std::collections::VecDeque;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::{BufMut, BytesMut};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};
use tracing::{debug, warn};

use crate::dns::filter::{DnsFilterEngine, DnsVerdict};
use crate::dns::safesearch::SafeSearchEngine;
use crate::error::{Error, Result};

const DEFAULT_DNS_PORT: u16 = 15353;
const MAX_DNS_PACKET_LEN: usize = 4096;
const MAX_UDP_RECV_BYTES: usize = 65_536;
const MAX_QNAME_JUMPS: usize = 16;
const TCP_CLIENT_READ_TIMEOUT: Duration = Duration::from_secs(5);
const UPSTREAM_UDP_TIMEOUT: Duration = Duration::from_millis(1500);
const UPSTREAM_TCP_TIMEOUT: Duration = Duration::from_millis(2500);

pub const MAX_RECENT_DNS_LOGS: usize = 50;

/// Mozilla Firefox DoH Canary domain (RFC draft).
/// Responding with NXDOMAIN signals to Firefox that local DNS policy is enforced,
/// disabling automatic DoH fallback to preserve local filtering.
pub const FIREFOX_DOH_CANARY_DOMAIN: &str = "use-application-dns.net";

const DNS_TYPE_A: u16 = 1;
const DNS_TYPE_AAAA: u16 = 28;
pub const DNS_TYPE_HTTPS: u16 = 65;
const DNS_CLASS_IN: u16 = 1;

const RCODE_NOERROR: u8 = 0;
const RCODE_SERVFAIL: u8 = 2;
const RCODE_NXDOMAIN: u8 = 3;
const RCODE_NOTIMP: u8 = 4;
const RCODE_REFUSED: u8 = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsProxyConfig {
    pub udp_bind: SocketAddr,
    pub tcp_bind: SocketAddr,
    pub safesearch_enabled: bool,
    pub sinkhole_ipv4: Ipv4Addr,
    pub sinkhole_ipv6: Ipv6Addr,
    pub response_ttl: u32,
    pub upstream_servers: Vec<SocketAddr>,
}

impl Default for DnsProxyConfig {
    fn default() -> Self {
        Self::loopback_with_port(DEFAULT_DNS_PORT)
    }
}

impl DnsProxyConfig {
    /// Ephemeral loopback config without external upstream forwarders (strictly offline for unit tests).
    pub fn loopback_ephemeral() -> Self {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        Self {
            udp_bind: addr,
            tcp_bind: addr,
            safesearch_enabled: true,
            sinkhole_ipv4: Ipv4Addr::UNSPECIFIED,
            sinkhole_ipv6: Ipv6Addr::UNSPECIFIED,
            response_ttl: 60,
            upstream_servers: Vec::new(),
        }
    }

    /// Standard loopback config with Cloudflare (1.1.1.1:53) and Google (8.8.8.8:53) upstream resolvers
    /// so allowed domains (web pages, CSS/JS/image CDNs) resolve seamlessly under the Android DNS VPN.
    pub fn loopback_with_port(port: u16) -> Self {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        Self {
            udp_bind: addr,
            tcp_bind: addr,
            safesearch_enabled: true,
            sinkhole_ipv4: Ipv4Addr::UNSPECIFIED,
            sinkhole_ipv6: Ipv6Addr::UNSPECIFIED,
            response_ttl: 60,
            upstream_servers: vec![
                SocketAddr::from((Ipv4Addr::new(1, 1, 1, 1), 53)),
                SocketAddr::from((Ipv4Addr::new(8, 8, 8, 8), 53)),
            ],
        }
    }

    pub fn with_upstreams(mut self, upstreams: Vec<SocketAddr>) -> Self {
        self.upstream_servers = upstreams;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsQueryLog {
    pub timestamp_ms: u64,
    pub timestamp_hms: String,
    pub domain: String,
    pub qtype: u16,
    pub latency_ms: u64,
    pub blocked: bool,
    pub safesearch_rewritten: bool,
    pub rcode: u8,
    pub resolved_ip: Option<String>,
    pub reason: String,
    pub rule_tag: String,
}

#[derive(Debug)]
pub struct DnsServerMetrics {
    pub total_queries: AtomicU64,
    pub blocked_queries: AtomicU64,
    pub recent_logs: Mutex<VecDeque<DnsQueryLog>>,
}

impl Default for DnsServerMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl DnsServerMetrics {
    pub fn new() -> Self {
        Self {
            total_queries: AtomicU64::new(0),
            blocked_queries: AtomicU64::new(0),
            recent_logs: Mutex::new(VecDeque::with_capacity(MAX_RECENT_DNS_LOGS)),
        }
    }

    pub fn record_query(&self, entry: DnsQueryLog) {
        self.total_queries.fetch_add(1, Ordering::Relaxed);
        if entry.blocked {
            self.blocked_queries.fetch_add(1, Ordering::Relaxed);
        }
        let mut guard = self
            .recent_logs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.len() >= MAX_RECENT_DNS_LOGS {
            let _ = guard.pop_back();
        }
        guard.push_front(entry);
    }

    pub fn total_queries(&self) -> u64 {
        self.total_queries.load(Ordering::Relaxed)
    }

    pub fn blocked_queries(&self) -> u64 {
        self.blocked_queries.load(Ordering::Relaxed)
    }

    pub fn block_rate_pct(&self) -> f64 {
        let total = self.total_queries();
        if total == 0 {
            return 0.0;
        }
        let blocked = self.blocked_queries();
        ((blocked as f64 / total as f64) * 1000.0).round() / 10.0
    }

    pub fn recent_logs_snapshot(&self) -> Vec<DnsQueryLog> {
        let guard = self
            .recent_logs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.iter().cloned().collect()
    }
}

pub fn format_hms_from_unix_ms(timestamp_ms: u64) -> String {
    let total_secs = timestamp_ms / 1000;
    let secs_of_day = total_secs % 86_400;
    let hours = secs_of_day / 3600;
    let minutes = (secs_of_day % 3600) / 60;
    let seconds = secs_of_day % 60;
    format!("{hours:02}:{minutes:02}:{seconds:02}")
}

pub struct DnsProxyServer {
    config: DnsProxyConfig,
    udp_socket: Arc<UdpSocket>,
    tcp_listener: TcpListener,
    udp_addr: SocketAddr,
    tcp_addr: SocketAddr,
    filter: Arc<RwLock<DnsFilterEngine>>,
    log_tx: mpsc::Sender<DnsQueryLog>,
    dropped_logs: Arc<AtomicU64>,
    metrics: Arc<DnsServerMetrics>,
}

impl DnsProxyServer {
    pub async fn bind(
        config: DnsProxyConfig,
        filter: DnsFilterEngine,
        log_tx: mpsc::Sender<DnsQueryLog>,
        dropped_logs: Arc<AtomicU64>,
    ) -> Result<Self> {
        Self::bind_with_shared_filter(config, Arc::new(RwLock::new(filter)), log_tx, dropped_logs)
            .await
    }

    pub async fn bind_with_shared_filter(
        config: DnsProxyConfig,
        filter: Arc<RwLock<DnsFilterEngine>>,
        log_tx: mpsc::Sender<DnsQueryLog>,
        dropped_logs: Arc<AtomicU64>,
    ) -> Result<Self> {
        Self::bind_with_metrics(
            config,
            filter,
            log_tx,
            dropped_logs,
            Arc::new(DnsServerMetrics::new()),
        )
        .await
    }

    pub async fn bind_with_metrics(
        config: DnsProxyConfig,
        filter: Arc<RwLock<DnsFilterEngine>>,
        log_tx: mpsc::Sender<DnsQueryLog>,
        dropped_logs: Arc<AtomicU64>,
        metrics: Arc<DnsServerMetrics>,
    ) -> Result<Self> {
        let udp_socket = UdpSocket::bind(config.udp_bind).await?;
        let udp_addr = udp_socket.local_addr()?;
        let tcp_listener = TcpListener::bind(config.tcp_bind).await?;
        let tcp_addr = tcp_listener.local_addr()?;

        debug!(
            udp = %udp_addr,
            tcp = %tcp_addr,
            "Bound local DNS proxy"
        );

        Ok(Self {
            config,
            udp_socket: Arc::new(udp_socket),
            tcp_listener,
            udp_addr,
            tcp_addr,
            filter,
            log_tx,
            dropped_logs,
            metrics,
        })
    }

    pub fn udp_addr(&self) -> SocketAddr {
        self.udp_addr
    }

    pub fn tcp_addr(&self) -> SocketAddr {
        self.tcp_addr
    }

    pub fn filter_handle(&self) -> Arc<RwLock<DnsFilterEngine>> {
        Arc::clone(&self.filter)
    }

    pub fn metrics_handle(&self) -> Arc<DnsServerMetrics> {
        Arc::clone(&self.metrics)
    }

    pub async fn run(self) -> Result<()> {
        let (_tx, rx) = watch::channel(false);
        self.run_until(rx).await
    }

    pub async fn run_until(self, mut shutdown: watch::Receiver<bool>) -> Result<()> {
        let mut udp_buf = [0u8; MAX_UDP_RECV_BYTES];
        let mut active_tasks: Vec<tokio::task::JoinHandle<()>> = Vec::new();

        loop {
            active_tasks.retain(|h| !h.is_finished());

            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                udp_res = self.udp_socket.recv_from(&mut udp_buf) => {
                    match udp_res {
                        Ok((len, peer_addr)) => {
                            if len > MAX_DNS_PACKET_LEN {
                                continue;
                            }
                            let pkt = udp_buf[..len].to_vec();
                            let sock = Arc::clone(&self.udp_socket);
                            let config = self.config.clone();
                            let filter = Arc::clone(&self.filter);
                            let log_tx = self.log_tx.clone();
                            let dropped_logs = Arc::clone(&self.dropped_logs);
                            let metrics = Arc::clone(&self.metrics);

                            if config.upstream_servers.is_empty() {
                                if let Some(response) = process_dns_packet_async(
                                    &pkt,
                                    &config,
                                    &filter,
                                    &log_tx,
                                    &dropped_logs,
                                    &metrics,
                                    false,
                                ).await {
                                    if let Err(err) = sock.send_to(&response, peer_addr).await {
                                        if !is_nonfatal_udp_err(&err) {
                                            warn!(peer = %peer_addr, error = %err, "Failed to send UDP DNS response");
                                        }
                                    }
                                }
                            } else {
                                let handle = tokio::spawn(async move {
                                    if let Some(response) = process_dns_packet_async(
                                        &pkt,
                                        &config,
                                        &filter,
                                        &log_tx,
                                        &dropped_logs,
                                        &metrics,
                                        false,
                                    ).await {
                                        if let Err(err) = sock.send_to(&response, peer_addr).await {
                                            if !is_nonfatal_udp_err(&err) {
                                                warn!(peer = %peer_addr, error = %err, "Failed to send UDP DNS response");
                                            }
                                        }
                                    }
                                });
                                active_tasks.push(handle);
                            }
                        }
                        Err(err) if is_nonfatal_udp_err(&err) => {
                            continue;
                        }
                        Err(err) => {
                            return Err(Error::Io(err));
                        }
                    }
                }
                tcp_res = self.tcp_listener.accept() => {
                    match tcp_res {
                        Ok((stream, _peer_addr)) => {
                            let config = self.config.clone();
                            let filter = Arc::clone(&self.filter);
                            let log_tx = self.log_tx.clone();
                            let dropped_logs = Arc::clone(&self.dropped_logs);
                            let metrics = Arc::clone(&self.metrics);
                            let handle = tokio::spawn(async move {
                                handle_tcp_client(stream, config, filter, log_tx, dropped_logs, metrics).await;
                            });
                            active_tasks.push(handle);
                        }
                        Err(err) => {
                            warn!(error = %err, "TCP DNS accept error");
                        }
                    }
                }
            }
        }

        for handle in active_tasks {
            handle.abort();
        }
        Ok(())
    }
}

fn is_nonfatal_udp_err(err: &std::io::Error) -> bool {
    err.raw_os_error() == Some(10040)
        || matches!(
            err.kind(),
            ErrorKind::ConnectionReset | ErrorKind::WouldBlock | ErrorKind::Interrupted
        )
}

async fn handle_tcp_client(
    mut stream: TcpStream,
    config: DnsProxyConfig,
    filter: Arc<RwLock<DnsFilterEngine>>,
    log_tx: mpsc::Sender<DnsQueryLog>,
    dropped_logs: Arc<AtomicU64>,
    metrics: Arc<DnsServerMetrics>,
) {
    loop {
        let mut len_buf = [0u8; 2];
        match tokio::time::timeout(TCP_CLIENT_READ_TIMEOUT, stream.read_exact(&mut len_buf)).await {
            Ok(Ok(_)) => {}
            Ok(Err(_)) | Err(_) => break,
        }

        let msg_len = u16::from_be_bytes(len_buf) as usize;
        if msg_len == 0 || msg_len > MAX_DNS_PACKET_LEN {
            break;
        }

        let mut pkt = vec![0u8; msg_len];
        match tokio::time::timeout(TCP_CLIENT_READ_TIMEOUT, stream.read_exact(&mut pkt)).await {
            Ok(Ok(_)) => {}
            Ok(Err(_)) | Err(_) => break,
        }

        let Some(response) =
            process_dns_packet_async(&pkt, &config, &filter, &log_tx, &dropped_logs, &metrics, true)
                .await
        else {
            break;
        };

        let Ok(resp_len) = u16::try_from(response.len()) else {
            break;
        };
        let mut frame = BytesMut::with_capacity(2 + response.len());
        frame.put_u16(resp_len);
        frame.put_slice(&response);
        if stream.write_all(&frame).await.is_err() {
            break;
        }
        if stream.flush().await.is_err() {
            break;
        }
    }
}

#[derive(Debug)]
struct ParsedDnsQuery {
    tx_id: u16,
    opcode: u8,
    rd: bool,
    domain: String,
    qtype: u16,
    qclass: u16,
}

async fn forward_to_upstreams(
    pkt: &[u8],
    upstreams: &[SocketAddr],
    prefer_tcp: bool,
) -> Option<Vec<u8>> {
    for &upstream in upstreams {
        if !prefer_tcp {
            if let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await {
                if sock.send_to(pkt, upstream).await.is_ok() {
                    let mut buf = [0u8; MAX_DNS_PACKET_LEN];
                    if let Ok(Ok((len, _))) =
                        tokio::time::timeout(UPSTREAM_UDP_TIMEOUT, sock.recv_from(&mut buf)).await
                    {
                        if len >= 12 && buf[0] == pkt[0] && buf[1] == pkt[1] {
                            let tc_bit = (buf[2] & 0x02) != 0;
                            if !tc_bit {
                                return Some(buf[..len].to_vec());
                            }
                        }
                    }
                }
            }
        }

        if let Ok(Ok(mut tcp)) =
            tokio::time::timeout(UPSTREAM_TCP_TIMEOUT, TcpStream::connect(upstream)).await
        {
            let Ok(qlen) = u16::try_from(pkt.len()) else {
                continue;
            };
            let mut frame = Vec::with_capacity(2 + pkt.len());
            frame.extend_from_slice(&qlen.to_be_bytes());
            frame.extend_from_slice(pkt);
            if tcp.write_all(&frame).await.is_err() {
                continue;
            }
            let mut rlen_buf = [0u8; 2];
            if tokio::time::timeout(UPSTREAM_TCP_TIMEOUT, tcp.read_exact(&mut rlen_buf))
                .await
                .is_err()
            {
                continue;
            }
            let rlen = u16::from_be_bytes(rlen_buf) as usize;
            if !(12..=MAX_DNS_PACKET_LEN).contains(&rlen) {
                continue;
            }
            let mut rbuf = vec![0u8; rlen];
            if tokio::time::timeout(UPSTREAM_TCP_TIMEOUT, tcp.read_exact(&mut rbuf))
                .await
                .is_ok()
                && rbuf[0] == pkt[0]
                && rbuf[1] == pkt[1]
            {
                return Some(rbuf);
            }
        }
    }
    None
}

fn skip_dns_name(pkt: &[u8], mut offset: usize) -> Option<usize> {
    let mut jumps = 0usize;
    loop {
        if offset >= pkt.len() {
            return None;
        }
        let b = pkt[offset];
        let tag = b & 0xC0;
        if tag == 0xC0 {
            if offset + 1 >= pkt.len() {
                return None;
            }
            return Some(offset + 2);
        } else if tag != 0 {
            return None;
        } else if b == 0 {
            return Some(offset + 1);
        } else {
            let label_len = b as usize;
            if label_len > 63 || offset + 1 + label_len > pkt.len() {
                return None;
            }
            offset += 1 + label_len;
            jumps += 1;
            if jumps > 128 {
                return None;
            }
        }
    }
}

fn extract_first_answer_ip(pkt: &[u8]) -> Option<String> {
    if pkt.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    if ancount == 0 {
        return None;
    }
    let mut offset = 12usize;
    for _ in 0..qdcount {
        offset = skip_dns_name(pkt, offset)?;
        offset = offset.checked_add(4)?;
        if offset > pkt.len() {
            return None;
        }
    }
    for _ in 0..ancount {
        offset = skip_dns_name(pkt, offset)?;
        if offset + 10 > pkt.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([pkt[offset], pkt[offset + 1]]);
        let rdlen = u16::from_be_bytes([pkt[offset + 8], pkt[offset + 9]]) as usize;
        offset += 10;
        if offset + rdlen > pkt.len() {
            return None;
        }
        if rtype == DNS_TYPE_A && rdlen == 4 {
            let ip = Ipv4Addr::new(
                pkt[offset],
                pkt[offset + 1],
                pkt[offset + 2],
                pkt[offset + 3],
            );
            return Some(ip.to_string());
        } else if rtype == DNS_TYPE_AAAA && rdlen == 16 {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&pkt[offset..offset + 16]);
            let ip = Ipv6Addr::from(octets);
            return Some(ip.to_string());
        }
        offset += rdlen;
    }
    None
}

async fn process_dns_packet_async(
    pkt: &[u8],
    config: &DnsProxyConfig,
    filter: &Arc<RwLock<DnsFilterEngine>>,
    log_tx: &mpsc::Sender<DnsQueryLog>,
    dropped_logs: &Arc<AtomicU64>,
    metrics: &Arc<DnsServerMetrics>,
    prefer_tcp: bool,
) -> Option<Vec<u8>> {
    let started = Instant::now();
    let query = parse_dns_query(pkt)?;

    if query.opcode != 0 {
        return Some(build_dns_response(
            &query,
            RCODE_NOTIMP,
            ResponseAnswer::None,
            config.response_ttl,
        ));
    }

    let (verdict, matched_tag) = {
        if query.domain.eq_ignore_ascii_case(FIREFOX_DOH_CANARY_DOMAIN) {
            (
                DnsVerdict::Block("Firefox DoH Canary (Enforce Local DNS)"),
                "Firefox Canary".to_string(),
            )
        } else {
            let guard = filter.read().unwrap_or_else(|e| e.into_inner());
            guard.evaluate_with_tag(&query.domain)
        }
    };

    let mut raw_upstream_response: Option<Vec<u8>> = None;

    let (rcode, answer, blocked, safesearch_rewritten, resolved_ip, reason, rule_tag) =
        match verdict {
            DnsVerdict::Block(reason) => {
                if query.domain.eq_ignore_ascii_case(FIREFOX_DOH_CANARY_DOMAIN) {
                    // Mozilla specification requires explicit NXDOMAIN response to disable DoH
                    (
                        RCODE_NXDOMAIN,
                        ResponseAnswer::None,
                        true,
                        false,
                        None,
                        reason.to_string(),
                        matched_tag,
                    )
                } else if query.qtype == DNS_TYPE_A {
                    (
                        RCODE_NOERROR,
                        ResponseAnswer::A(config.sinkhole_ipv4),
                        true,
                        false,
                        Some(config.sinkhole_ipv4.to_string()),
                        reason.to_string(),
                        matched_tag,
                    )
                } else if query.qtype == DNS_TYPE_AAAA {
                    (
                        RCODE_NOERROR,
                        ResponseAnswer::Aaaa(config.sinkhole_ipv6),
                        true,
                        false,
                        Some(config.sinkhole_ipv6.to_string()),
                        reason.to_string(),
                        matched_tag,
                    )
                } else {
                    (
                        RCODE_NXDOMAIN,
                        ResponseAnswer::None,
                        true,
                        false,
                        None,
                        reason.to_string(),
                        matched_tag,
                    )
                }
            }
            DnsVerdict::Allow => {
                let ss_match = if config.safesearch_enabled {
                    SafeSearchEngine::rewrite_domain(&query.domain)
                } else {
                    None
                };

                if let Some((canonical, vip)) = ss_match {
                    if query.qtype == DNS_TYPE_A {
                        (
                            RCODE_NOERROR,
                            ResponseAnswer::A(vip),
                            false,
                            true,
                            Some(vip.to_string()),
                            format!("SafeSearch rewrite -> {canonical}"),
                            "SafeSearch".to_string(),
                        )
                    } else {
                        (
                            RCODE_NOERROR,
                            ResponseAnswer::None,
                            false,
                            true,
                            None,
                            format!("SafeSearch IPv6/other suppressed -> {canonical}"),
                            "SafeSearch".to_string(),
                        )
                    }
                } else if !config.upstream_servers.is_empty() {
                    if let Some(up_bytes) =
                        forward_to_upstreams(pkt, &config.upstream_servers, prefer_tcp).await
                    {
                        let up_rcode = up_bytes[3] & 0x0F;
                        let first_ip = extract_first_answer_ip(&up_bytes);
                        raw_upstream_response = Some(up_bytes);
                        (
                            up_rcode,
                            ResponseAnswer::None,
                            false,
                            false,
                            first_ip,
                            "Resolved via upstream DNS".to_string(),
                            "Upstream Allowed".to_string(),
                        )
                    } else {
                        (
                            RCODE_SERVFAIL,
                            ResponseAnswer::None,
                            false,
                            false,
                            None,
                            "Upstream DNS timeout".to_string(),
                            "Upstream Allowed".to_string(),
                        )
                    }
                } else {
                    (
                        RCODE_REFUSED,
                        ResponseAnswer::None,
                        false,
                        false,
                        None,
                        "Offline mode: no external DNS forwarder".to_string(),
                        "Upstream Allowed".to_string(),
                    )
                }
            }
        };

    let timestamp_ms = current_timestamp_ms();
    let latency_ms = u64::try_from(started.elapsed().as_millis())
        .unwrap_or(1)
        .max(1);
    let log_entry = DnsQueryLog {
        timestamp_ms,
        timestamp_hms: format_hms_from_unix_ms(timestamp_ms),
        domain: query.domain.clone(),
        qtype: query.qtype,
        latency_ms,
        blocked,
        safesearch_rewritten,
        rcode,
        resolved_ip,
        reason,
        rule_tag,
    };

    metrics.record_query(log_entry.clone());

    if log_tx.try_send(log_entry).is_err() {
        dropped_logs.fetch_add(1, Ordering::Relaxed);
    }

    if let Some(raw_resp) = raw_upstream_response {
        return Some(raw_resp);
    }

    Some(build_dns_response(
        &query,
        rcode,
        answer,
        config.response_ttl,
    ))
}

fn parse_dns_query(pkt: &[u8]) -> Option<ParsedDnsQuery> {
    if pkt.len() < 12 {
        return None;
    }

    let tx_id = u16::from_be_bytes([pkt[0], pkt[1]]);
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    let is_response = (flags & 0x8000) != 0;
    let opcode = ((flags >> 11) & 0x0F) as u8;
    let rd = (flags & 0x0100) != 0;
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);

    if is_response || qdcount == 0 {
        return None;
    }

    let (domain, next_offset) = parse_qname(pkt, 12)?;
    if next_offset + 4 > pkt.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[next_offset], pkt[next_offset + 1]]);
    let qclass = u16::from_be_bytes([pkt[next_offset + 2], pkt[next_offset + 3]]);

    Some(ParsedDnsQuery {
        tx_id,
        opcode,
        rd,
        domain,
        qtype,
        qclass,
    })
}

fn parse_qname(pkt: &[u8], start_offset: usize) -> Option<(String, usize)> {
    let mut offset = start_offset;
    let mut next_offset_after_qname: Option<usize> = None;
    let mut jumps = 0usize;
    let mut total_wire_len = 0usize;
    let mut labels: Vec<String> = Vec::new();

    loop {
        if offset >= pkt.len() {
            return None;
        }
        let len_byte = pkt[offset];
        let tag = len_byte & 0xC0;

        if tag == 0xC0 {
            if offset + 1 >= pkt.len() {
                return None;
            }
            let ptr = ((u16::from(len_byte & 0x3F) << 8) | u16::from(pkt[offset + 1])) as usize;
            if ptr < 12 || ptr >= offset {
                return None;
            }
            if next_offset_after_qname.is_none() {
                next_offset_after_qname = Some(offset + 2);
            }
            jumps += 1;
            if jumps > MAX_QNAME_JUMPS {
                return None;
            }
            offset = ptr;
        } else if tag != 0 {
            return None;
        } else if len_byte == 0 {
            total_wire_len += 1;
            if total_wire_len > 255 {
                return None;
            }
            let end_offset = next_offset_after_qname.unwrap_or(offset + 1);
            return Some((labels.join("."), end_offset));
        } else {
            let label_len = len_byte as usize;
            if label_len > 63 || offset + 1 + label_len > pkt.len() {
                return None;
            }
            total_wire_len += 1 + label_len;
            if total_wire_len > 255 {
                return None;
            }
            let label_bytes = &pkt[offset + 1..offset + 1 + label_len];
            let label = String::from_utf8_lossy(label_bytes).to_ascii_lowercase();
            labels.push(label);
            offset += 1 + label_len;
        }
    }
}

enum ResponseAnswer {
    None,
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
}

fn build_dns_response(
    query: &ParsedDnsQuery,
    rcode: u8,
    answer: ResponseAnswer,
    ttl: u32,
) -> Vec<u8> {
    let ancount: u16 = match answer {
        ResponseAnswer::None => 0,
        ResponseAnswer::A(_) | ResponseAnswer::Aaaa(_) => 1,
    };

    let mut flags: u16 = 0x8000;
    flags |= u16::from(query.opcode & 0x0F) << 11;
    if query.rd {
        flags |= 0x0100;
    }
    flags |= u16::from(rcode & 0x0F);

    let mut buf = BytesMut::with_capacity(128);
    buf.put_u16(query.tx_id);
    buf.put_u16(flags);
    buf.put_u16(1);
    buf.put_u16(ancount);
    buf.put_u16(0);
    buf.put_u16(0);

    if !query.domain.is_empty() {
        for label in query.domain.split('.') {
            let bytes = label.as_bytes();
            let capped_len = bytes.len().min(63);
            buf.put_u8(capped_len as u8);
            buf.put_slice(&bytes[..capped_len]);
        }
    }
    buf.put_u8(0);
    buf.put_u16(query.qtype);
    buf.put_u16(query.qclass);

    match answer {
        ResponseAnswer::None => {}
        ResponseAnswer::A(ip) => {
            buf.put_u16(0xC00C);
            buf.put_u16(DNS_TYPE_A);
            buf.put_u16(DNS_CLASS_IN);
            buf.put_u32(ttl);
            buf.put_u16(4);
            buf.put_slice(&ip.octets());
        }
        ResponseAnswer::Aaaa(ip) => {
            buf.put_u16(0xC00C);
            buf.put_u16(DNS_TYPE_AAAA);
            buf.put_u16(DNS_CLASS_IN);
            buf.put_u32(ttl);
            buf.put_u16(16);
            buf.put_slice(&ip.octets());
        }
    }

    buf.to_vec()
}

fn current_timestamp_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_test_query(tx_id: u16, domain: &str, qtype: u16) -> Vec<u8> {
        let mut buf = BytesMut::with_capacity(64);
        buf.put_u16(tx_id);
        buf.put_u16(0x0100);
        buf.put_u16(1);
        buf.put_u16(0);
        buf.put_u16(0);
        buf.put_u16(0);
        for label in domain.trim_end_matches('.').split('.') {
            if !label.is_empty() {
                buf.put_u8(label.len() as u8);
                buf.put_slice(label.as_bytes());
            }
        }
        buf.put_u8(0);
        buf.put_u16(qtype);
        buf.put_u16(1);
        buf.to_vec()
    }

    #[tokio::test]
    async fn test_dns_proxy_block_safesearch_and_refused_udp_tcp() {
        let mut filter = DnsFilterEngine::new();
        filter.add_block_rule("ads.tracker.local");

        let (tx, mut rx) = mpsc::channel(32);
        let dropped = Arc::new(AtomicU64::new(0));
        let server = DnsProxyServer::bind(
            DnsProxyConfig::loopback_ephemeral(),
            filter,
            tx,
            Arc::clone(&dropped),
        )
        .await
        .expect("bind");
        let udp_addr = server.udp_addr();
        let tcp_addr = server.tcp_addr();
        let metrics = server.metrics_handle();

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let handle = tokio::spawn(async move { server.run_until(shutdown_rx).await });

        let sock = UdpSocket::bind("127.0.0.1:0").await.expect("udp");
        let mut buf = [0u8; 512];

        // 1. Blocked A -> 0.0.0.0
        sock.send_to(
            &build_test_query(0x1001, "sub.ads.tracker.local", DNS_TYPE_A),
            udp_addr,
        )
        .await
        .expect("send");
        let (n, _) = sock.recv_from(&mut buf).await.expect("recv");
        assert_eq!(u16::from_be_bytes([buf[0], buf[1]]), 0x1001);
        assert_eq!(buf[3] & 0x0F, RCODE_NOERROR);
        assert_eq!(u16::from_be_bytes([buf[6], buf[7]]), 1);
        assert_eq!(&buf[n - 4..n], &[0, 0, 0, 0]);

        // 2. Blocked AAAA -> ::
        sock.send_to(
            &build_test_query(0x1002, "ads.tracker.local", DNS_TYPE_AAAA),
            udp_addr,
        )
        .await
        .expect("send");
        let (n, _) = sock.recv_from(&mut buf).await.expect("recv");
        assert_eq!(buf[3] & 0x0F, RCODE_NOERROR);
        assert_eq!(&buf[n - 16..n], &[0u8; 16]);

        // 3. Blocked TXT -> NXDOMAIN
        sock.send_to(&build_test_query(0x1003, "ads.tracker.local", 16), udp_addr)
            .await
            .expect("send");
        let _ = sock.recv_from(&mut buf).await.expect("recv");
        assert_eq!(buf[3] & 0x0F, RCODE_NXDOMAIN);
        assert_eq!(u16::from_be_bytes([buf[6], buf[7]]), 0);

        // 4. SafeSearch AAAA suppressed (ANCOUNT=0)
        sock.send_to(
            &build_test_query(0x1004, "www.google.com", DNS_TYPE_AAAA),
            udp_addr,
        )
        .await
        .expect("send");
        let _ = sock.recv_from(&mut buf).await.expect("recv");
        assert_eq!(buf[3] & 0x0F, RCODE_NOERROR);
        assert_eq!(u16::from_be_bytes([buf[6], buf[7]]), 0);

        // 5. Unblocked non-SafeSearch -> REFUSED (RCODE 5) when upstream_servers is empty
        sock.send_to(
            &build_test_query(0x1005, "example.org", DNS_TYPE_A),
            udp_addr,
        )
        .await
        .expect("send");
        let _ = sock.recv_from(&mut buf).await.expect("recv");
        assert_eq!(buf[3] & 0x0F, RCODE_REFUSED);

        // 6. Malformed truncated packet silently dropped before valid TCP check
        sock.send_to(&[0x01, 0x02], udp_addr)
            .await
            .expect("send bad");
        sock.send_to(
            &build_test_query(0x1006, "www.bing.com", DNS_TYPE_A),
            udp_addr,
        )
        .await
        .expect("send valid");
        let (n, _) = sock.recv_from(&mut buf).await.expect("recv valid");
        assert_eq!(u16::from_be_bytes([buf[0], buf[1]]), 0x1006);
        assert_eq!(&buf[n - 4..n], &[204, 79, 197, 220]);

        // 7. TCP query
        let mut tcp = TcpStream::connect(tcp_addr).await.expect("tcp");
        let q = build_test_query(0x2001, "www.google.fr", DNS_TYPE_A);
        tcp.write_all(&(q.len() as u16).to_be_bytes())
            .await
            .expect("w");
        tcp.write_all(&q).await.expect("w");
        let mut len_b = [0u8; 2];
        tcp.read_exact(&mut len_b).await.expect("r");
        let rlen = u16::from_be_bytes(len_b) as usize;
        let mut rbuf = vec![0u8; rlen];
        tcp.read_exact(&mut rbuf).await.expect("r");
        assert_eq!(u16::from_be_bytes([rbuf[0], rbuf[1]]), 0x2001);
        assert_eq!(&rbuf[rlen - 4..rlen], &[216, 239, 38, 120]);

        let log = rx.try_recv().expect("at least one log");
        assert!(log.blocked);
        assert_eq!(log.rule_tag, "Custom Rule");
        assert_eq!(metrics.total_queries(), 7);
        assert_eq!(metrics.blocked_queries(), 3);

        let _ = shutdown_tx.send(true);
        handle.await.expect("join").expect("clean shutdown");
    }

    #[tokio::test]
    async fn test_dns_proxy_forwards_allowed_queries_to_upstream_resolver() {
        // Start a mock upstream DNS server on 127.0.0.1:0 that answers 93.184.216.34 for any A query
        let upstream_sock = UdpSocket::bind("127.0.0.1:0").await.expect("upstream bind");
        let upstream_addr = upstream_sock.local_addr().expect("upstream addr");

        let upstream_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok((len, peer)) = upstream_sock.recv_from(&mut buf).await {
                if let Some(parsed) = parse_dns_query(&buf[..len]) {
                    let resp = build_dns_response(
                        &parsed,
                        RCODE_NOERROR,
                        ResponseAnswer::A(Ipv4Addr::new(93, 184, 216, 34)),
                        120,
                    );
                    let _ = upstream_sock.send_to(&resp, peer).await;
                }
            }
        });

        let filter = DnsFilterEngine::new();
        let (tx, _rx) = mpsc::channel(32);
        let dropped = Arc::new(AtomicU64::new(0));
        let config = DnsProxyConfig::loopback_ephemeral().with_upstreams(vec![upstream_addr]);

        let server = DnsProxyServer::bind(config, filter, tx, dropped)
            .await
            .expect("bind");
        let udp_addr = server.udp_addr();
        let metrics = server.metrics_handle();

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let handle = tokio::spawn(async move { server.run_until(shutdown_rx).await });

        let client = UdpSocket::bind("127.0.0.1:0").await.expect("client");
        let mut rbuf = [0u8; 512];

        // 1. Blocked tracker domain -> 0.0.0.0 locally (REF #1)
        client
            .send_to(
                &build_test_query(0x3101, "googleads.g.doubleclick.net", DNS_TYPE_A),
                udp_addr,
            )
            .await
            .expect("send blocked");
        let (n1, _) = client.recv_from(&mut rbuf).await.expect("recv blocked");
        assert_eq!(&rbuf[n1 - 4..n1], &[0, 0, 0, 0]);

        // 2. Allowed website/CDN domain (e.g. cdn.scan-manga.com) -> forwarded to upstream -> 93.184.216.34
        client
            .send_to(
                &build_test_query(0x3102, "cdn.scan-manga.com", DNS_TYPE_A),
                udp_addr,
            )
            .await
            .expect("send allowed");
        let (n2, _) = client.recv_from(&mut rbuf).await.expect("recv allowed");
        assert_eq!(rbuf[3] & 0x0F, RCODE_NOERROR);
        assert_eq!(&rbuf[n2 - 4..n2], &[93, 184, 216, 34]);

        let logs = metrics.recent_logs_snapshot();
        assert_eq!(logs.len(), 2);
        assert_eq!(logs[0].domain, "cdn.scan-manga.com");
        assert!(!logs[0].blocked);
        assert_eq!(logs[0].resolved_ip, Some("93.184.216.34".to_string()));
        assert_eq!(logs[0].rule_tag, "Upstream Allowed");

        let _ = upstream_task.await;
        let _ = shutdown_tx.send(true);
        handle.await.expect("join").expect("clean shutdown");
    }

    #[test]
    fn test_dns_server_metrics_bounded_ring_buffer_50_entries() {
        let metrics = DnsServerMetrics::new();
        for i in 0..65u64 {
            let blocked = i % 2 == 0;
            metrics.record_query(DnsQueryLog {
                timestamp_ms: 1_700_000_000_000 + i * 1000,
                timestamp_hms: format_hms_from_unix_ms(1_700_000_000_000 + i * 1000),
                domain: format!("host-{i}.example.com"),
                qtype: DNS_TYPE_A,
                latency_ms: 1,
                blocked,
                safesearch_rewritten: false,
                rcode: RCODE_NOERROR,
                resolved_ip: Some("0.0.0.0".to_string()),
                reason: "test".to_string(),
                rule_tag: if blocked {
                    "REF #1".to_string()
                } else {
                    "Allowed".to_string()
                },
            });
        }
        assert_eq!(metrics.total_queries(), 65);
        assert_eq!(metrics.blocked_queries(), 33);
        let snap = metrics.recent_logs_snapshot();
        assert_eq!(snap.len(), MAX_RECENT_DNS_LOGS);
        assert_eq!(snap[0].domain, "host-64.example.com");
        assert_eq!(snap[MAX_RECENT_DNS_LOGS - 1].domain, "host-15.example.com");
    }

    #[tokio::test]
    async fn test_dns_proxy_survives_oversized_udp_and_rejects_header_pointer() {
        let mut filter = DnsFilterEngine::new();
        filter.add_block_rule("a");

        let (tx, _rx) = mpsc::channel(32);
        let dropped = Arc::new(AtomicU64::new(0));
        let server =
            DnsProxyServer::bind(DnsProxyConfig::loopback_ephemeral(), filter, tx, dropped)
                .await
                .expect("bind");
        let udp_addr = server.udp_addr();
        let tcp_addr = server.tcp_addr();

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let handle = tokio::spawn(async move { server.run_until(shutdown_rx).await });

        let sock = UdpSocket::bind("127.0.0.1:0").await.expect("udp");

        sock.send_to(&vec![0x41u8; 4097], udp_addr)
            .await
            .expect("send 4097");
        tokio::time::sleep(Duration::from_millis(20)).await;
        sock.send_to(&vec![0x42u8; 65_507], udp_addr)
            .await
            .expect("send 65507");
        tokio::time::sleep(Duration::from_millis(20)).await;

        let header_ptr_pkt = [
            0x01, b'a',
            0x00, 0x00,
            0x00, 0x01,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0xC0, 0x00,
            0x00, 0x01,
            0x00, 0x01,
        ];
        sock.send_to(&header_ptr_pkt, udp_addr)
            .await
            .expect("send header ptr");
        tokio::time::sleep(Duration::from_millis(20)).await;

        sock.send_to(
            &build_test_query(0x7777, "www.google.com", DNS_TYPE_A),
            udp_addr,
        )
        .await
        .expect("send valid udp");
        let mut buf = [0u8; 512];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
            .await
            .expect("udp recv timeout")
            .expect("udp recv");
        assert_eq!(u16::from_be_bytes([buf[0], buf[1]]), 0x7777);
        assert_eq!(&buf[n - 4..n], &[216, 239, 38, 120]);

        let mut tcp = TcpStream::connect(tcp_addr).await.expect("tcp");
        let q = build_test_query(0x8888, "www.bing.com", DNS_TYPE_A);
        tcp.write_all(&(q.len() as u16).to_be_bytes())
            .await
            .expect("w");
        tcp.write_all(&q).await.expect("w");
        let mut len_b = [0u8; 2];
        tcp.read_exact(&mut len_b).await.expect("r");
        let rlen = u16::from_be_bytes(len_b) as usize;
        let mut rbuf = vec![0u8; rlen];
        tcp.read_exact(&mut rbuf).await.expect("r");
        assert_eq!(u16::from_be_bytes([rbuf[0], rbuf[1]]), 0x8888);
        assert_eq!(&rbuf[rlen - 4..rlen], &[204, 79, 197, 220]);

        let _ = shutdown_tx.send(true);
        handle.await.expect("join").expect("clean shutdown");
    }
}
