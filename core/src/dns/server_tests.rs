use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use bytes::{BufMut, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

use super::{
    build_dns_response, format_hms_from_unix_ms, parse_dns_query, process_dns_packet_async,
    DnsProxyConfig, DnsProxyServer, DnsQueryLog, DnsServerMetrics, ResponseAnswer, DNS_TYPE_A,
    DNS_TYPE_AAAA, DNS_TYPE_HTTPS, FIREFOX_DOH_CANARY_DOMAIN, MAX_RECENT_DNS_LOGS, RCODE_NOERROR,
    RCODE_NOTIMP, RCODE_NXDOMAIN, RCODE_REFUSED, RCODE_SERVFAIL,
};
use crate::dns::filter::DnsFilterEngine;

const A: u16 = DNS_TYPE_A;
const AAAA: u16 = DNS_TYPE_AAAA;
const HTTPS: u16 = DNS_TYPE_HTTPS;
const CANARY: &str = FIREFOX_DOH_CANARY_DOMAIN;
const TC: &str = "Firefox Canary";
const TU: &str = "Upstream Allowed";

struct Ctx {
    config: DnsProxyConfig,
    filter: Arc<RwLock<DnsFilterEngine>>,
    log_tx: mpsc::Sender<DnsQueryLog>,
    log_rx: mpsc::Receiver<DnsQueryLog>,
    dropped: Arc<AtomicU64>,
    metrics: Arc<DnsServerMetrics>,
}

impl Ctx {
    fn new(safesearch: bool, upstreams: Vec<SocketAddr>, filter: DnsFilterEngine) -> Self {
        let mut config = DnsProxyConfig::loopback_ephemeral().with_upstreams(upstreams);
        config.safesearch_enabled = safesearch;
        let (log_tx, log_rx) = mpsc::channel(32);
        Self {
            config,
            filter: Arc::new(RwLock::new(filter)),
            log_tx,
            log_rx,
            dropped: Arc::new(AtomicU64::new(0)),
            metrics: Arc::new(DnsServerMetrics::new()),
        }
    }

    fn off(safesearch: bool) -> Self {
        Self::new(safesearch, Vec::new(), DnsFilterEngine::new())
    }

    fn blk(domain: &str) -> Self {
        let mut f = DnsFilterEngine::new();
        f.add_block_rule(domain);
        Self::new(true, Vec::new(), f)
    }

    async fn try_pkt(&self, pkt: &[u8], prefer_tcp: bool) -> Option<Vec<u8>> {
        process_dns_packet_async(
            pkt,
            &self.config,
            &self.filter,
            &self.log_tx,
            &self.dropped,
            &self.metrics,
            prefer_tcp,
        )
        .await
    }

    async fn send(&self, pkt: &[u8]) -> Vec<u8> {
        self.try_pkt(pkt, false).await.expect("invariant: resp")
    }

    async fn send_log(&mut self, pkt: &[u8]) -> (Vec<u8>, DnsQueryLog) {
        let resp = self.send(pkt).await;
        let log = self.log_rx.try_recv().expect("invariant: log");
        (resp, log)
    }

    async fn send_tcp_log(&mut self, pkt: &[u8]) -> (Vec<u8>, DnsQueryLog) {
        let resp = self.try_pkt(pkt, true).await.expect("invariant: tcp resp");
        let log = self.log_rx.try_recv().expect("invariant: log");
        (resp, log)
    }
}

fn q_op(tx_id: u16, opcode: u8, domain: &str, qtype: u16) -> Vec<u8> {
    let mut buf = BytesMut::with_capacity(64);
    buf.put_u16(tx_id);
    buf.put_u16(0x0100u16 | (u16::from(opcode & 0x0F) << 11));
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

fn q(tx_id: u16, domain: &str, qtype: u16) -> Vec<u8> {
    q_op(tx_id, 0, domain, qtype)
}

fn hdr(resp: &[u8], tx_id: u16, rcode: u8, ancount: u16) {
    assert!(resp.len() >= 12, "resp len < 12");
    assert_eq!(u16::from_be_bytes([resp[0], resp[1]]), tx_id);
    assert_eq!(resp[2] & 0x80, 0x80, "QR bit unset");
    assert_eq!(resp[3] & 0x0F, rcode, "RCODE");
    assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), ancount, "ANCOUNT");
}

fn assert_canary(resp: &[u8], log: &DnsQueryLog, tx_id: u16) {
    hdr(resp, tx_id, RCODE_NXDOMAIN, 0);
    assert!(log.blocked);
    assert_eq!(log.rule_tag, TC);
}

fn assert_refused_allowed(resp: &[u8], log: &DnsQueryLog, tx_id: u16) {
    hdr(resp, tx_id, RCODE_REFUSED, 0);
    assert!(!log.blocked);
    assert_eq!(log.rule_tag, TU);
}

fn assert_safesearch_vip(resp: &[u8], log: &DnsQueryLog, tx_id: u16, ip: [u8; 4]) {
    hdr(resp, tx_id, RCODE_NOERROR, 1);
    assert_eq!(ipv4(resp), ip);
    assert!(log.safesearch_rewritten);
    assert!(!log.blocked);
}

fn ipv4(resp: &[u8]) -> [u8; 4] {
    assert!(resp.len() >= 16, "IPv4 resp too short");
    let n = resp.len();
    [resp[n - 4], resp[n - 3], resp[n - 2], resp[n - 1]]
}

fn ipv6(resp: &[u8]) -> [u8; 16] {
    assert!(resp.len() >= 28, "IPv6 resp too short");
    let mut out = [0u8; 16];
    out.copy_from_slice(&resp[resp.len() - 16..]);
    out
}

fn make_log(idx: u64, blocked: bool) -> DnsQueryLog {
    let ts = 1_700_000_000_000 + idx * 1000;
    DnsQueryLog {
        timestamp_ms: ts,
        timestamp_hms: format_hms_from_unix_ms(ts),
        domain: format!("host-{idx}.example.com"),
        qtype: A,
        latency_ms: 1,
        blocked,
        safesearch_rewritten: false,
        rcode: RCODE_NOERROR,
        resolved_ip: Some("0.0.0.0".to_string()),
        reason: "test".to_string(),
        rule_tag: if blocked { "REF #1" } else { "Allowed" }.to_string(),
    }
}

fn seed_logs(metrics: &DnsServerMetrics, count: u64) {
    for i in 0..count {
        metrics.record_query(make_log(i, i % 2 == 0));
    }
}

async fn udp_mock(rcode: u8, ip: Option<Ipv4Addr>) -> (SocketAddr, JoinHandle<()>) {
    let sock = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("invariant: bind UDP");
    let addr = sock.local_addr().expect("invariant: UDP addr");
    let h = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        if let Ok((len, peer)) = sock.recv_from(&mut buf).await {
            if let Some(parsed) = parse_dns_query(&buf[..len]) {
                let ans = ip.map_or(ResponseAnswer::None, ResponseAnswer::A);
                let _ = sock
                    .send_to(&build_dns_response(&parsed, rcode, ans, 120), peer)
                    .await;
            }
        }
    });
    (addr, h)
}

async fn eof_tcp_mock() -> (SocketAddr, JoinHandle<()>) {
    let ln = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("invariant: bind TCP");
    let addr = ln.local_addr().expect("invariant: TCP addr");
    let h = tokio::spawn(async move {
        if let Ok((stream, _)) = ln.accept().await {
            drop(stream);
        }
    });
    (addr, h)
}

async fn spawn_proxy() -> (
    SocketAddr,
    SocketAddr,
    Arc<DnsServerMetrics>,
    watch::Sender<bool>,
    JoinHandle<crate::error::Result<()>>,
) {
    let (tx, _rx) = mpsc::channel(16);
    let dropped = Arc::new(AtomicU64::new(0));
    let server = DnsProxyServer::bind(
        DnsProxyConfig::loopback_ephemeral(),
        DnsFilterEngine::new(),
        tx,
        dropped,
    )
    .await
    .expect("invariant: bind proxy");
    let (udp, tcp, metrics) = (
        server.udp_addr(),
        server.tcp_addr(),
        server.metrics_handle(),
    );
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let handle = tokio::spawn(async move { server.run_until(shutdown_rx).await });
    (udp, tcp, metrics, shutdown_tx, handle)
}

#[tokio::test]
async fn firefox_canary_a_returns_nxdomain_with_qr_and_empty_answer() {
    // Arrange
    let mut c = Ctx::off(true);
    let p = q(0x1201, CANARY, A);
    // Act
    let (r, l) = c.send_log(&p).await;
    // Assert
    assert_canary(&r, &l, 0x1201);
    assert_eq!(l.domain, CANARY);
    assert_eq!(l.resolved_ip, None);
    assert_eq!(c.metrics.blocked_queries(), 1);
}

#[tokio::test]
async fn firefox_canary_aaaa_returns_nxdomain_not_sinkhole_ipv6() {
    // Arrange
    let mut c = Ctx::off(true);
    let p = q(0x1202, CANARY, AAAA);
    // Act
    let (r, l) = c.send_log(&p).await;
    // Assert
    assert_canary(&r, &l, 0x1202);
    assert_eq!(l.resolved_ip, None);
}

#[tokio::test]
async fn firefox_canary_https_type65_returns_nxdomain_empty_answer() {
    // Arrange
    let mut c = Ctx::off(true);
    let p = q(0x1203, CANARY, HTTPS);
    // Act
    let (r, l) = c.send_log(&p).await;
    // Assert
    assert_canary(&r, &l, 0x1203);
    assert_eq!(l.qtype, HTTPS);
}

#[tokio::test]
async fn firefox_canary_uppercase_is_matched_case_insensitively() {
    // Arrange
    let mut c = Ctx::off(true);
    let p = q(0x1204, "USE-APPLICATION-DNS.NET", A);
    // Act
    let (r, l) = c.send_log(&p).await;
    // Assert
    assert_canary(&r, &l, 0x1204);
    assert_eq!(l.domain, CANARY);
}

#[tokio::test]
async fn firefox_canary_trailing_dot_normalizes_and_returns_nxdomain() {
    // Arrange
    let mut c = Ctx::off(true);
    let p = q(0x1205, "use-application-dns.net.", A);
    // Act
    let (r, l) = c.send_log(&p).await;
    // Assert
    assert_canary(&r, &l, 0x1205);
    assert_eq!(l.domain, CANARY);
}

#[tokio::test]
async fn firefox_canary_ignores_filter_allowlist_override() {
    // Arrange
    let mut f = DnsFilterEngine::new();
    f.add_allow_rule(CANARY);
    let mut c = Ctx::new(true, Vec::new(), f);
    let p = q(0x1206, CANARY, A);
    // Act
    let (r, l) = c.send_log(&p).await;
    // Assert
    assert_canary(&r, &l, 0x1206);
}

#[tokio::test]
async fn allowed_domain_does_not_trigger_firefox_canary_nxdomain() {
    // Arrange
    let mut c = Ctx::off(false);
    let p = q(0x1207, "example.org", A);
    // Act
    let (r, l) = c.send_log(&p).await;
    // Assert
    assert_refused_allowed(&r, &l, 0x1207);
    assert_eq!(c.metrics.blocked_queries(), 0);
}

#[tokio::test]
async fn blocked_domain_type65_https_returns_nxdomain_empty_answer() {
    // Arrange
    let mut c = Ctx::off(true);
    let p = q(0x2101, "ad.doubleclick.net", HTTPS);
    // Act
    let (r, l) = c.send_log(&p).await;
    // Assert
    hdr(&r, 0x2101, RCODE_NXDOMAIN, 0);
    assert!(l.blocked);
    assert_eq!(l.rule_tag, "REF #1");
    assert_eq!(l.qtype, HTTPS);
}

#[tokio::test]
async fn allowed_domain_type65_https_offline_returns_refused() {
    // Arrange
    let mut c = Ctx::off(false);
    let p = q(0x2102, "example.org", HTTPS);
    // Act
    let (r, l) = c.send_log(&p).await;
    // Assert
    assert_refused_allowed(&r, &l, 0x2102);
}

#[tokio::test]
async fn allowed_domain_type65_https_forwards_to_mock_upstream() {
    // Arrange
    let (up, h) = udp_mock(RCODE_NOERROR, None).await;
    let mut c = Ctx::new(false, vec![up], DnsFilterEngine::new());
    let p = q(0x2103, "example.org", HTTPS);
    // Act
    let (r, l) = c.send_log(&p).await;
    // Assert
    hdr(&r, 0x2103, RCODE_NOERROR, 0);
    assert!(!l.blocked);
    assert_eq!(l.rule_tag, TU);
    h.await.expect("invariant: join");
}

#[tokio::test]
async fn blocked_custom_domain_a_returns_sinkhole_ipv4() {
    // Arrange
    let mut c = Ctx::blk("ads.tracker.local");
    let p = q(0x2104, "sub.ads.tracker.local", A);
    // Act
    let (r, l) = c.send_log(&p).await;
    // Assert
    hdr(&r, 0x2104, RCODE_NOERROR, 1);
    assert_eq!(ipv4(&r), [0, 0, 0, 0]);
    assert!(l.blocked);
    assert_eq!(l.rule_tag, "Custom Rule");
}

#[tokio::test]
async fn blocked_custom_domain_aaaa_returns_sinkhole_ipv6() {
    // Arrange
    let mut c = Ctx::blk("ads.tracker.local");
    let p = q(0x2105, "ads.tracker.local", AAAA);
    // Act
    let (r, l) = c.send_log(&p).await;
    // Assert
    hdr(&r, 0x2105, RCODE_NOERROR, 1);
    assert_eq!(ipv6(&r), [0u8; 16]);
    assert!(l.blocked);
}

#[tokio::test]
async fn blocked_custom_domain_txt_returns_nxdomain_empty_answer() {
    // Arrange
    let mut c = Ctx::blk("ads.tracker.local");
    let p = q(0x2106, "ads.tracker.local", 16);
    // Act
    let (r, l) = c.send_log(&p).await;
    // Assert
    hdr(&r, 0x2106, RCODE_NXDOMAIN, 0);
    assert!(l.blocked);
    assert_eq!(l.resolved_ip, None);
}

#[tokio::test]
async fn chromium_random_probe_offline_returns_refused_unblocked() {
    // Arrange
    let mut c = Ctx::off(true);
    let p = q(0x3101, "xklqwpzmt.local", A);
    // Act
    let (r, l) = c.send_log(&p).await;
    // Assert
    assert_refused_allowed(&r, &l, 0x3101);
}

#[tokio::test]
async fn chromium_random_probe_forwards_upstream_nxdomain_unblocked() {
    // Arrange
    let (up, h) = udp_mock(RCODE_NXDOMAIN, None).await;
    let mut c = Ctx::new(true, vec![up], DnsFilterEngine::new());
    let p = q(0x3102, "xklqwpzmt.local", A);
    // Act
    let (r, l) = c.send_log(&p).await;
    // Assert
    hdr(&r, 0x3102, RCODE_NXDOMAIN, 0);
    assert!(!l.blocked);
    assert_eq!(l.rcode, RCODE_NXDOMAIN);
    assert_eq!(l.rule_tag, TU);
    h.await.expect("invariant: join");
}

#[tokio::test]
async fn apple_captive_portal_forwards_to_upstream_and_logs_ip() {
    // Arrange
    let (up, h) = udp_mock(RCODE_NOERROR, Some(Ipv4Addr::new(17, 253, 144, 10))).await;
    let mut c = Ctx::new(true, vec![up], DnsFilterEngine::new());
    let p = q(0x3103, "captive.apple.com", A);
    // Act
    let (r, l) = c.send_log(&p).await;
    // Assert
    hdr(&r, 0x3103, RCODE_NOERROR, 1);
    assert_eq!(ipv4(&r), [17, 253, 144, 10]);
    assert!(!l.blocked);
    assert_eq!(l.resolved_ip, Some("17.253.144.10".to_string()));
    h.await.expect("invariant: join");
}

#[tokio::test]
async fn apple_telemetry_metrics_icloud_is_blocked_by_seed_catalog() {
    // Arrange
    let mut c = Ctx::off(true);
    let p = q(0x3104, "metrics.icloud.com", A);
    // Act
    let (r, l) = c.send_log(&p).await;
    // Assert
    hdr(&r, 0x3104, RCODE_NOERROR, 1);
    assert_eq!(ipv4(&r), [0, 0, 0, 0]);
    assert!(l.blocked);
    assert_eq!(l.rule_tag, "REF #1");
}

#[tokio::test]
async fn icloud_private_relay_domain_is_not_blocked_by_default_filter() {
    // Arrange
    let mut c = Ctx::off(true);
    let p = q(0x3105, "mask.icloud.com", A);
    // Act
    let (r, l) = c.send_log(&p).await;
    // Assert
    assert_refused_allowed(&r, &l, 0x3105);
}

#[tokio::test]
async fn safesearch_google_a_rewrites_to_strict_vip() {
    // Arrange
    let mut c = Ctx::off(true);
    let p = q(0x4101, "www.google.com", A);
    // Act
    let (r, l) = c.send_log(&p).await;
    // Assert
    assert_safesearch_vip(&r, &l, 0x4101, [216, 239, 38, 120]);
    assert_eq!(l.rule_tag, "SafeSearch");
}

#[tokio::test]
async fn safesearch_bing_a_rewrites_to_strict_vip() {
    // Arrange
    let mut c = Ctx::off(true);
    let p = q(0x4102, "www.bing.com", A);
    // Act
    let (r, l) = c.send_log(&p).await;
    // Assert
    assert_safesearch_vip(&r, &l, 0x4102, [204, 79, 197, 220]);
}

#[tokio::test]
async fn safesearch_duckduckgo_a_rewrites_to_strict_vip() {
    // Arrange
    let mut c = Ctx::off(true);
    let p = q(0x4103, "duckduckgo.com", A);
    // Act
    let (r, l) = c.send_log(&p).await;
    // Assert
    assert_safesearch_vip(&r, &l, 0x4103, [52, 142, 124, 215]);
}

#[tokio::test]
async fn safesearch_youtube_a_rewrites_to_restricted_vip() {
    // Arrange
    let mut c = Ctx::off(true);
    c.config.extended_safesearch_enabled = true;
    let p = q(0x4104, "www.youtube.com", A);
    // Act
    let (r, l) = c.send_log(&p).await;
    // Assert
    assert_safesearch_vip(&r, &l, 0x4104, [216, 239, 38, 119]);
}

#[tokio::test]
async fn safesearch_aaaa_is_suppressed_with_empty_answer() {
    // Arrange
    let mut c = Ctx::off(true);
    let p = q(0x4105, "www.google.com", AAAA);
    // Act
    let (r, l) = c.send_log(&p).await;
    // Assert
    hdr(&r, 0x4105, RCODE_NOERROR, 0);
    assert!(l.safesearch_rewritten);
    assert_eq!(l.resolved_ip, None);
}

#[tokio::test]
async fn safesearch_https_type65_is_suppressed_with_empty_answer() {
    // Arrange
    let mut c = Ctx::off(true);
    let p = q(0x4106, "www.google.com", HTTPS);
    // Act
    let (r, l) = c.send_log(&p).await;
    // Assert
    hdr(&r, 0x4106, RCODE_NOERROR, 0);
    assert!(l.safesearch_rewritten);
    assert_eq!(l.resolved_ip, None);
}

#[tokio::test]
async fn safesearch_disabled_does_not_rewrite_google_to_vip() {
    // Arrange
    let mut c = Ctx::off(false);
    let p = q(0x4107, "www.google.com", A);
    // Act
    let (r, l) = c.send_log(&p).await;
    // Assert
    assert_refused_allowed(&r, &l, 0x4107);
    assert!(!l.safesearch_rewritten);
}

#[tokio::test]
async fn non_zero_opcode_returns_notimp_without_logging() {
    // Arrange
    let c = Ctx::off(true);
    let pkt = q_op(0x5101, 2, "example.org", A);
    // Act
    let r = c.send(&pkt).await;
    // Assert
    hdr(&r, 0x5101, RCODE_NOTIMP, 0);
    assert_eq!(c.metrics.total_queries(), 0);
}

#[tokio::test]
async fn truncated_packet_is_silently_dropped_without_logging() {
    // Arrange
    let c = Ctx::off(true);
    let pkt = [0x01u8, 0x02];
    // Act
    let r = c.try_pkt(&pkt, false).await;
    // Assert
    assert_eq!(r, None);
    assert_eq!(c.metrics.total_queries(), 0);
}

#[tokio::test]
async fn header_pointer_packet_is_silently_dropped_without_logging() {
    // Arrange
    let c = Ctx::off(true);
    let pkt = [
        0x01, b'a', 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 0x00, 0, 1, 0, 1,
    ];
    // Act
    let r = c.try_pkt(&pkt, false).await;
    // Assert
    assert_eq!(r, None);
    assert_eq!(c.metrics.total_queries(), 0);
}

#[tokio::test]
async fn upstream_eof_failure_returns_servfail() {
    // Arrange
    let (up, h) = eof_tcp_mock().await;
    let mut c = Ctx::new(false, vec![up], DnsFilterEngine::new());
    let p = q(0x5103, "example.org", A);
    // Act
    let (r, l) = c.send_tcp_log(&p).await;
    // Assert
    hdr(&r, 0x5103, RCODE_SERVFAIL, 0);
    assert!(!l.blocked);
    assert_eq!(l.rcode, RCODE_SERVFAIL);
    h.await.expect("invariant: join");
}

#[test]
fn metrics_ring_buffer_evicts_oldest_entry_past_50_capacity() {
    // Arrange
    let metrics = DnsServerMetrics::new();
    seed_logs(&metrics, MAX_RECENT_DNS_LOGS as u64);
    // Act
    metrics.record_query(make_log(50, true));
    // Assert
    let snap = metrics.recent_logs_snapshot();
    assert_eq!(metrics.total_queries(), 51);
    assert_eq!(metrics.blocked_queries(), 26);
    assert_eq!(snap.len(), MAX_RECENT_DNS_LOGS);
    assert_eq!(snap[0].domain, "host-50.example.com");
    assert_eq!(snap[MAX_RECENT_DNS_LOGS - 1].domain, "host-1.example.com");
}

#[tokio::test]
async fn oversized_udp_datagram_is_ignored_and_server_survives() {
    // Arrange
    let (udp_addr, _tcp, metrics, shutdown_tx, handle) = spawn_proxy().await;
    let sock = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("invariant: bind UDP");
    let mut buf = [0u8; 512];
    // Act
    sock.send_to(&vec![0x41u8; 4097], udp_addr)
        .await
        .expect("invariant: send 4097");
    sock.send_to(&q(0x7777, "www.google.com", A), udp_addr)
        .await
        .expect("invariant: send UDP");
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
        .await
        .expect("invariant: timeout")
        .expect("invariant: recv");
    // Assert
    hdr(&buf[..n], 0x7777, RCODE_NOERROR, 1);
    assert_eq!(ipv4(&buf[..n]), [216, 239, 38, 120]);
    assert_eq!(metrics.total_queries(), 1);
    let _ = shutdown_tx.send(true);
    handle
        .await
        .expect("invariant: join")
        .expect("invariant: shutdown");
}

#[tokio::test]
async fn tcp_framed_safesearch_query_rewrites_google_fr_to_strict_vip() {
    // Arrange
    let (_udp, tcp_addr, metrics, shutdown_tx, handle) = spawn_proxy().await;
    let mut tcp = TcpStream::connect(tcp_addr)
        .await
        .expect("invariant: TCP connect");
    let pkt = q(0x6101, "www.google.fr", A);
    let mut len_b = [0u8; 2];
    // Act
    tcp.write_all(&(pkt.len() as u16).to_be_bytes())
        .await
        .expect("invariant: write len");
    tcp.write_all(&pkt).await.expect("invariant: write body");
    tcp.read_exact(&mut len_b)
        .await
        .expect("invariant: read len");
    let mut rbuf = vec![0u8; u16::from_be_bytes(len_b) as usize];
    tcp.read_exact(&mut rbuf)
        .await
        .expect("invariant: read body");
    // Assert
    hdr(&rbuf, 0x6101, RCODE_NOERROR, 1);
    assert_eq!(ipv4(&rbuf), [216, 239, 38, 120]);
    assert_eq!(metrics.total_queries(), 1);
    let _ = shutdown_tx.send(true);
    handle
        .await
        .expect("invariant: join")
        .expect("invariant: shutdown");
}

#[tokio::test]
async fn split_horizon_forwards_local_printer_queries_to_local_upstream() {
    // Mock local LAN DNS responder returning 192.168.128.42 for hp47cf6c.local
    let local_sock = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("invariant: bind mock local DNS");
    let local_addr = local_sock.local_addr().expect("invariant: local addr");
    let local_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        if let Ok((n, src)) = local_sock.recv_from(&mut buf).await {
            if let Some(parsed) = parse_dns_query(&buf[..n]) {
                let resp = build_dns_response(
                    &parsed,
                    RCODE_NOERROR,
                    ResponseAnswer::A(Ipv4Addr::new(192, 168, 128, 42)),
                    60,
                );
                let _ = local_sock.send_to(&resp, src).await;
            }
        }
    });

    let mut c = Ctx::off(false);
    c.config = c.config.with_local_upstreams(vec![local_addr]);
    let pkt = q(0x5512, "hp47cf6c.local", A);
    let (resp, log) = c.send_log(&pkt).await;

    hdr(&resp, 0x5512, RCODE_NOERROR, 1);
    assert_eq!(ipv4(&resp), [192, 168, 128, 42]);
    assert!(!log.blocked);
    assert_eq!(log.rule_tag, "Local LAN");
    let _ = local_task.await;
}
