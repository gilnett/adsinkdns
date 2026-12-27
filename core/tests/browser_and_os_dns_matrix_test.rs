//! PR #4.1: Browser & OS DNS Matrix Integration Tests.
//!
//! Validates deterministic blocking, upstream forwarding, and probe handling across:
//! - Firefox DoH Canary (`use-application-dns.net` -> NXDOMAIN)
//! - Chromium / Edge / Brave SVCB & Type 65 HTTPS query resilience and startup probes
//! - Apple captive portal probe (`captive.apple.com`)
//! - Multi-task concurrent SafeSearch and sinkhole resolution under contention

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use adsinkdns_core::dns::filter::DnsFilterEngine;
use adsinkdns_core::dns::server::{
    DnsProxyConfig, DnsProxyServer, DnsQueryLog, DnsServerMetrics, DNS_TYPE_HTTPS,
    FIREFOX_DOH_CANARY_DOMAIN,
};
use bytes::{BufMut, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};

const QTYPE_A: u16 = 1;
const RCODE_NOERROR: u8 = 0;
const RCODE_NXDOMAIN: u8 = 3;
const RCODE_REFUSED: u8 = 5;
const DNS_TIMEOUT: Duration = Duration::from_secs(2);
const TAG_CANARY: &str = "Firefox Canary";
const TAG_UP: &str = "Upstream Allowed";

fn encode_dns_query(domain: &str, qtype: u16, tx_id: u16) -> Vec<u8> {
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

fn skip_dns_name(pkt: &[u8], mut offset: usize) -> usize {
    loop {
        assert!(offset < pkt.len(), "truncated DNS name");
        let len = pkt[offset];
        if (len & 0xC0) == 0xC0 {
            assert!(offset + 1 < pkt.len(), "truncated DNS ptr");
            return offset + 2;
        }
        if len == 0 {
            return offset + 1;
        }
        assert!((len as usize) <= 63, "invalid DNS label");
        offset += 1 + (len as usize);
        assert!(offset <= pkt.len(), "DNS label out of bounds");
    }
}

struct ParsedDnsResponse {
    tx_id: u16,
    qr: bool,
    aa: bool,
    rcode: u8,
    ancount: u16,
    first_a: Option<Ipv4Addr>,
}

impl ParsedDnsResponse {
    fn parse(pkt: &[u8]) -> Self {
        assert!(pkt.len() >= 12, "DNS response < 12 bytes");
        let tx_id = u16::from_be_bytes([pkt[0], pkt[1]]);
        let qr = (pkt[2] & 0x80) != 0;
        let aa = (pkt[2] & 0x04) != 0;
        let rcode = pkt[3] & 0x0F;
        let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
        let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);

        let mut off = 12usize;
        for _ in 0..qdcount {
            off = skip_dns_name(pkt, off);
            assert!(off + 4 <= pkt.len(), "truncated DNS question");
            off += 4;
        }

        let mut first_a = None;
        if ancount > 0 {
            off = skip_dns_name(pkt, off);
            assert!(off + 10 <= pkt.len(), "truncated DNS answer");
            let rtype = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
            let rdlen = u16::from_be_bytes([pkt[off + 8], pkt[off + 9]]) as usize;
            let rs = off + 10;
            assert!(rs + rdlen <= pkt.len(), "truncated DNS RDATA");
            if rtype == QTYPE_A && rdlen == 4 {
                first_a = Some(Ipv4Addr::new(
                    pkt[rs],
                    pkt[rs + 1],
                    pkt[rs + 2],
                    pkt[rs + 3],
                ));
            }
        }

        Self {
            tx_id,
            qr,
            aa,
            rcode,
            ancount,
            first_a,
        }
    }
}

fn assert_resp(r: &ParsedDnsResponse, tx_id: u16, rcode: u8, ancount: u16) {
    assert_eq!(r.tx_id, tx_id, "TX ID mismatch");
    assert!(r.qr, "QR bit must be set");
    assert_eq!(r.rcode, rcode, "RCODE mismatch");
    assert_eq!(r.ancount, ancount, "ANCOUNT mismatch");
}

fn assert_allowed_log(log: &DnsQueryLog, qtype: u16) {
    assert!(!log.blocked);
    assert_eq!(log.qtype, qtype);
    assert_eq!(log.rule_tag, TAG_UP);
}

struct MockUpstreamUdp {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    handle: JoinHandle<()>,
}

impl MockUpstreamUdp {
    async fn spawn(
        rcode: u8,
        answer_a: Option<Ipv4Addr>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Self {
        let sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind mock UDP");
        let addr = sock.local_addr().expect("mock UDP addr");
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_c = Arc::clone(&hits);

        let handle = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() { break; }
                    }
                    recv = sock.recv_from(&mut buf) => {
                        let Ok((len, peer)) = recv else { break; };
                        hits_c.fetch_add(1, Ordering::SeqCst);
                        let pkt = &buf[..len];
                        let qd_end = skip_dns_name(pkt, 12) + 4;
                        let mut resp = BytesMut::with_capacity(qd_end + 16);
                        resp.put_slice(&pkt[..qd_end]);
                        resp[2] = 0x84 | (pkt[2] & 0x01);
                        resp[3] = rcode & 0x0F;
                        resp[6] = 0;
                        if let Some(ip) = answer_a {
                            resp[7] = 1;
                            resp.put_u16(0xC00C);
                            resp.put_u16(QTYPE_A);
                            resp.put_u16(1);
                            resp.put_u32(60);
                            resp.put_u16(4);
                            resp.put_slice(&ip.octets());
                        } else {
                            resp[7] = 0;
                        }
                        let _ = sock.send_to(&resp, peer).await;
                    }
                }
            }
        });

        Self { addr, hits, handle }
    }
}

#[derive(Clone, Copy)]
struct ConcurrentQueryCase {
    domain: &'static str,
    expected_rcode: u8,
    expected_ancount: u16,
    expected_a: Option<Ipv4Addr>,
}

impl ConcurrentQueryCase {
    const fn new(domain: &'static str, rcode: u8, ancount: u16, a: Option<Ipv4Addr>) -> Self {
        Self {
            domain,
            expected_rcode: rcode,
            expected_ancount: ancount,
            expected_a: a,
        }
    }
}

struct TestDnsHarness {
    udp_addr: SocketAddr,
    tcp_addr: SocketAddr,
    log_rx: mpsc::Receiver<DnsQueryLog>,
    metrics: Arc<DnsServerMetrics>,
    shutdown_tx: Option<watch::Sender<bool>>,
    server_handle: Option<JoinHandle<adsinkdns_core::Result<()>>>,
    upstream: Option<MockUpstreamUdp>,
}

impl TestDnsHarness {
    async fn start_offline(safesearch: bool) -> Self {
        let mut config = DnsProxyConfig::loopback_ephemeral();
        config.safesearch_enabled = safesearch;
        Self::start_inner(config, None, None).await
    }

    async fn start_with_mock_upstream(
        safesearch: bool,
        rcode: u8,
        answer_a: Option<Ipv4Addr>,
    ) -> Self {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let upstream = MockUpstreamUdp::spawn(rcode, answer_a, shutdown_rx).await;
        let mut config = DnsProxyConfig::loopback_ephemeral().with_upstreams(vec![upstream.addr]);
        config.safesearch_enabled = safesearch;
        Self::start_inner(config, Some(upstream), Some(shutdown_tx)).await
    }

    async fn start_inner(
        config: DnsProxyConfig,
        upstream: Option<MockUpstreamUdp>,
        existing_shutdown: Option<watch::Sender<bool>>,
    ) -> Self {
        let shutdown_tx = existing_shutdown.unwrap_or_else(|| watch::channel(false).0);
        let shutdown_rx = shutdown_tx.subscribe();
        let (log_tx, log_rx) = mpsc::channel(512);
        let dropped = Arc::new(AtomicU64::new(0));
        let metrics = Arc::new(DnsServerMetrics::default());

        let server = DnsProxyServer::bind_with_metrics(
            config,
            Arc::new(RwLock::new(DnsFilterEngine::new())),
            log_tx,
            dropped,
            Arc::clone(&metrics),
        )
        .await
        .expect("bind ephemeral DNS proxy");

        let (udp_addr, tcp_addr) = (server.udp_addr(), server.tcp_addr());
        let server_handle = tokio::spawn(server.run_until(shutdown_rx));
        Self {
            udp_addr,
            tcp_addr,
            log_rx,
            metrics,
            shutdown_tx: Some(shutdown_tx),
            server_handle: Some(server_handle),
            upstream,
        }
    }

    async fn query_udp(&self, domain: &str, qtype: u16, tx_id: u16) -> ParsedDnsResponse {
        let sock = UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind UDP client");
        sock.send_to(&encode_dns_query(domain, qtype, tx_id), self.udp_addr)
            .await
            .expect("send UDP query");
        let mut buf = [0u8; 512];
        let (len, _) = tokio::time::timeout(DNS_TIMEOUT, sock.recv_from(&mut buf))
            .await
            .expect("UDP timeout")
            .expect("UDP recv");
        ParsedDnsResponse::parse(&buf[..len])
    }

    async fn query_tcp(&self, domain: &str, qtype: u16, tx_id: u16) -> ParsedDnsResponse {
        let mut s = tokio::time::timeout(DNS_TIMEOUT, TcpStream::connect(self.tcp_addr))
            .await
            .expect("TCP timeout")
            .expect("TCP connect");
        let pkt = encode_dns_query(domain, qtype, tx_id);
        let len_b = u16::try_from(pkt.len())
            .expect("TCP len fits u16")
            .to_be_bytes();
        s.write_all(&len_b).await.expect("write TCP len");
        s.write_all(&pkt).await.expect("write TCP body");

        let mut resp_len_b = [0u8; 2];
        tokio::time::timeout(DNS_TIMEOUT, s.read_exact(&mut resp_len_b))
            .await
            .expect("TCP len timeout")
            .expect("read TCP len");
        let mut rbuf = vec![0u8; u16::from_be_bytes(resp_len_b) as usize];
        tokio::time::timeout(DNS_TIMEOUT, s.read_exact(&mut rbuf))
            .await
            .expect("TCP body timeout")
            .expect("read TCP body");
        ParsedDnsResponse::parse(&rbuf)
    }

    async fn udp_and_log(
        &mut self,
        domain: &str,
        qtype: u16,
        tx_id: u16,
    ) -> (ParsedDnsResponse, DnsQueryLog) {
        let resp = self.query_udp(domain, qtype, tx_id).await;
        let log = self.next_log().await;
        (resp, log)
    }

    async fn next_log(&mut self) -> DnsQueryLog {
        tokio::time::timeout(DNS_TIMEOUT, self.log_rx.recv())
            .await
            .expect("query log timeout")
            .expect("expected query log")
    }

    fn metrics(&self) -> &Arc<DnsServerMetrics> {
        &self.metrics
    }

    fn upstream_hits(&self) -> usize {
        self.upstream
            .as_ref()
            .map_or(0, |up| up.hits.load(Ordering::SeqCst))
    }

    async fn run_concurrent_udp_matrix(
        &self,
        cases: &[ConcurrentQueryCase; 4],
        tasks: usize,
        rounds_per_task: usize,
    ) -> usize {
        let mut set = JoinSet::new();
        for task_idx in 0..tasks {
            let target = self.udp_addr;
            let row_set = *cases;
            set.spawn(async move {
                let sock = UdpSocket::bind("127.0.0.1:0").await.expect("worker bind");
                let mut buf = [0u8; 512];
                for round in 0..rounds_per_task {
                    let c = row_set[(task_idx + round) % row_set.len()];
                    let tx_id = ((task_idx * 100) + round + 1) as u16;
                    sock.send_to(&encode_dns_query(c.domain, QTYPE_A, tx_id), target)
                        .await
                        .expect("worker send");
                    let (len, _) = tokio::time::timeout(DNS_TIMEOUT, sock.recv_from(&mut buf))
                        .await
                        .expect("worker timeout")
                        .expect("worker recv");
                    let r = ParsedDnsResponse::parse(&buf[..len]);
                    assert_resp(&r, tx_id, c.expected_rcode, c.expected_ancount);
                    assert_eq!(r.first_a, c.expected_a, "IPv4 mismatch for {}", c.domain);
                }
                rounds_per_task
            });
        }

        let mut completed = 0usize;
        while let Some(res) = set.join_next().await {
            completed += res.expect("concurrent worker panicked");
        }
        completed
    }

    async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(handle) = self.server_handle.take() {
            handle.await.expect("server join").expect("clean shutdown");
        }
        if let Some(up) = self.upstream.take() {
            up.handle.await.expect("upstream join");
        }
    }
}

impl Drop for TestDnsHarness {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(handle) = self.server_handle.take() {
            handle.abort();
        }
        if let Some(up) = self.upstream.take() {
            up.handle.abort();
        }
    }
}

#[tokio::test]
async fn firefox_doh_canary_udp_returns_nxdomain_and_logs_block() {
    // Arrange
    let up_ip = Ipv4Addr::new(198, 51, 100, 10);
    let mut dns = TestDnsHarness::start_with_mock_upstream(true, RCODE_NOERROR, Some(up_ip)).await;
    // Act
    let (resp, log) = dns
        .udp_and_log(FIREFOX_DOH_CANARY_DOMAIN, QTYPE_A, 0x1201)
        .await;
    // Assert
    assert_resp(&resp, 0x1201, RCODE_NXDOMAIN, 0);
    assert!(!resp.aa);
    assert_eq!(resp.first_a, None);
    assert_eq!(dns.upstream_hits(), 0);
    assert_eq!(log.domain, FIREFOX_DOH_CANARY_DOMAIN);
    assert!(log.blocked);
    assert_eq!(log.rule_tag, TAG_CANARY);
    assert_eq!(dns.metrics().blocked_queries(), 1);
    dns.shutdown().await;
}

#[tokio::test]
async fn firefox_doh_canary_is_case_insensitive_over_udp() {
    // Arrange
    let mut dns = TestDnsHarness::start_offline(false).await;
    // Act
    let (resp, log) = dns
        .udp_and_log("USE-APPLICATION-DNS.NET", QTYPE_A, 0x1202)
        .await;
    // Assert
    assert_resp(&resp, 0x1202, RCODE_NXDOMAIN, 0);
    assert!(log.blocked);
    assert_eq!(log.rule_tag, TAG_CANARY);
    dns.shutdown().await;
}

#[tokio::test]
async fn firefox_doh_canary_over_tcp_returns_nxdomain() {
    // Arrange
    let mut dns = TestDnsHarness::start_offline(false).await;
    // Act
    let resp = dns
        .query_tcp(FIREFOX_DOH_CANARY_DOMAIN, QTYPE_A, 0x1203)
        .await;
    let log = dns.next_log().await;
    // Assert
    assert_resp(&resp, 0x1203, RCODE_NXDOMAIN, 0);
    assert!(log.blocked);
    assert_eq!(log.rule_tag, TAG_CANARY);
    dns.shutdown().await;
}

#[tokio::test]
async fn allowed_domain_does_not_trigger_firefox_canary() {
    // Arrange
    let up_ip = Ipv4Addr::new(198, 51, 100, 20);
    let mut dns = TestDnsHarness::start_with_mock_upstream(false, RCODE_NOERROR, Some(up_ip)).await;
    // Act
    let (resp, log) = dns
        .udp_and_log("not-use-application-dns.net", QTYPE_A, 0x1204)
        .await;
    // Assert
    assert_resp(&resp, 0x1204, RCODE_NOERROR, 1);
    assert!(resp.aa);
    assert_eq!(resp.first_a, Some(up_ip));
    assert_eq!(dns.upstream_hits(), 1);
    assert_allowed_log(&log, QTYPE_A);
    dns.shutdown().await;
}

#[tokio::test]
async fn blocked_domain_type65_https_returns_nxdomain_without_forwarding() {
    // Arrange
    let mut dns = TestDnsHarness::start_with_mock_upstream(true, RCODE_NOERROR, None).await;
    // Act
    let (resp, log) = dns
        .udp_and_log("ad.doubleclick.net", DNS_TYPE_HTTPS, 0x2201)
        .await;
    // Assert
    assert_resp(&resp, 0x2201, RCODE_NXDOMAIN, 0);
    assert!(!resp.aa);
    assert_eq!(dns.upstream_hits(), 0);
    assert!(log.blocked);
    assert_eq!(log.qtype, DNS_TYPE_HTTPS);
    assert_eq!(log.rule_tag, "REF #1");
    dns.shutdown().await;
}

#[tokio::test]
async fn allowed_domain_type65_https_forwards_to_mock_upstream() {
    // Arrange
    let mut dns = TestDnsHarness::start_with_mock_upstream(false, RCODE_NOERROR, None).await;
    // Act
    let (resp, log) = dns.udp_and_log("example.com", DNS_TYPE_HTTPS, 0x2202).await;
    // Assert
    assert_resp(&resp, 0x2202, RCODE_NOERROR, 0);
    assert!(resp.aa);
    assert_eq!(dns.upstream_hits(), 1);
    assert_allowed_log(&log, DNS_TYPE_HTTPS);
    dns.shutdown().await;
}

#[tokio::test]
async fn allowed_domain_type65_https_offline_returns_refused() {
    // Arrange
    let mut dns = TestDnsHarness::start_offline(false).await;
    // Act
    let (resp, log) = dns.udp_and_log("example.com", DNS_TYPE_HTTPS, 0x2203).await;
    // Assert
    assert_resp(&resp, 0x2203, RCODE_REFUSED, 0);
    assert_allowed_log(&log, DNS_TYPE_HTTPS);
    dns.shutdown().await;
}

#[tokio::test]
async fn chromium_random_startup_probe_offline_returns_refused_without_blocking() {
    // Arrange
    let mut dns = TestDnsHarness::start_offline(false).await;
    // Act
    let (resp, log) = dns.udp_and_log("xklqwpzmt.local", QTYPE_A, 0x3201).await;
    // Assert
    assert_resp(&resp, 0x3201, RCODE_REFUSED, 0);
    assert_allowed_log(&log, QTYPE_A);
    dns.shutdown().await;
}

#[tokio::test]
async fn chromium_random_startup_probe_forwards_upstream_nxdomain_without_blocking() {
    // Arrange
    let mut dns = TestDnsHarness::start_with_mock_upstream(false, RCODE_NXDOMAIN, None).await;
    // Act
    let (resp, log) = dns.udp_and_log("xklqwpzmt.local", QTYPE_A, 0x3202).await;
    // Assert
    assert_resp(&resp, 0x3202, RCODE_NXDOMAIN, 0);
    assert!(resp.aa);
    assert_eq!(dns.upstream_hits(), 1);
    assert_allowed_log(&log, QTYPE_A);
    dns.shutdown().await;
}

#[tokio::test]
async fn apple_captive_portal_resolves_via_mock_upstream_without_blocking() {
    // Arrange
    let up_ip = Ipv4Addr::new(198, 51, 100, 30);
    let mut dns = TestDnsHarness::start_with_mock_upstream(false, RCODE_NOERROR, Some(up_ip)).await;
    // Act
    let (resp, log) = dns.udp_and_log("captive.apple.com", QTYPE_A, 0x4201).await;
    // Assert
    assert_resp(&resp, 0x4201, RCODE_NOERROR, 1);
    assert!(resp.aa);
    assert_eq!(resp.first_a, Some(up_ip));
    assert_eq!(dns.upstream_hits(), 1);
    assert_allowed_log(&log, QTYPE_A);
    assert_eq!(log.resolved_ip, Some("198.51.100.30".to_string()));
    dns.shutdown().await;
}

#[tokio::test]
async fn apple_captive_portal_offline_returns_refused_without_blocking() {
    // Arrange
    let mut dns = TestDnsHarness::start_offline(false).await;
    // Act
    let (resp, log) = dns.udp_and_log("captive.apple.com", QTYPE_A, 0x4202).await;
    // Assert
    assert_resp(&resp, 0x4202, RCODE_REFUSED, 0);
    assert_allowed_log(&log, QTYPE_A);
    dns.shutdown().await;
}

#[tokio::test]
async fn concurrent_safesearch_and_sinkhole_matrix_completes_deterministically() {
    // Arrange
    let dns = TestDnsHarness::start_offline(true).await;
    let cases = [
        ConcurrentQueryCase::new(
            "www.google.com",
            RCODE_NOERROR,
            1,
            Some(Ipv4Addr::new(216, 239, 38, 120)),
        ),
        ConcurrentQueryCase::new(
            "duckduckgo.com",
            RCODE_NOERROR,
            1,
            Some(Ipv4Addr::new(52, 142, 124, 215)),
        ),
        ConcurrentQueryCase::new(
            "ad.doubleclick.net",
            RCODE_NOERROR,
            1,
            Some(Ipv4Addr::UNSPECIFIED),
        ),
        ConcurrentQueryCase::new(
            "analytics.google.com",
            RCODE_NOERROR,
            1,
            Some(Ipv4Addr::UNSPECIFIED),
        ),
    ];
    // Act
    let completed = dns.run_concurrent_udp_matrix(&cases, 16, 10).await;
    // Assert
    assert_eq!(completed, 160);
    assert_eq!(dns.metrics().total_queries(), 160);
    assert_eq!(dns.metrics().blocked_queries(), 80);
    dns.shutdown().await;
}
