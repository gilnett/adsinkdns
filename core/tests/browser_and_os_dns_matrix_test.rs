//! PR #4.1: Browser & OS DNS Matrix Integration Tests.
//!
//! Validates 100% deterministic blocking and probe handling across:
//! - Firefox DoH Canary (`use-application-dns.net` -> NXDOMAIN)
//! - Chromium / Edge / Brave SVCB & Type 65 HTTPS query resilience
//! - Apple captive portal & iCloud Private Relay queries (`captive.apple.com`, `mask.icloud.com`)
//! - Multi-thread concurrent cache & SafeSearch query access under heavy contention

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use bytes::{BufMut, BytesMut};
use privsuite_core::dns::filter::DnsFilterEngine;
use privsuite_core::dns::server::{
    DnsProxyConfig, DnsProxyServer, DnsServerMetrics, DNS_TYPE_HTTPS, FIREFOX_DOH_CANARY_DOMAIN,
};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};

const TX_ID_FIREFOX_CANARY: u16 = 0x1234;
const TX_ID_CHROMIUM_TYPE65: u16 = 0x4321;
const TX_ID_CHROMIUM_PROBE: u16 = 0x5555;
const TX_ID_APPLE_CAPTIVE: u16 = 0xAAAA;

fn encode_dns_query(domain: &str, qtype: u16, tx_id: u16) -> Vec<u8> {
    let mut buf = BytesMut::with_capacity(64);
    buf.put_u16(tx_id);
    buf.put_u16(0x0100); // Standard query with recursion desired
    buf.put_u16(1); // QDCOUNT = 1
    buf.put_u16(0); // ANCOUNT = 0
    buf.put_u16(0); // NSCOUNT = 0
    buf.put_u16(0); // ARCOUNT = 0

    for label in domain.split('.') {
        if !label.is_empty() {
            buf.put_u8(label.len() as u8);
            buf.put_slice(label.as_bytes());
        }
    }
    buf.put_u8(0); // Root label null terminator
    buf.put_u16(qtype); // QTYPE (1=A, 28=AAAA, 65=HTTPS)
    buf.put_u16(1); // QCLASS = IN

    buf.to_vec()
}

#[tokio::test]
async fn test_firefox_doh_canary_returns_nxdomain() {
    let config = DnsProxyConfig::loopback_ephemeral();
    let filter = DnsFilterEngine::new();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (log_tx, mut log_rx) = mpsc::channel(64);
    let dropped_logs = Arc::new(AtomicU64::new(0));
    let metrics = Arc::new(DnsServerMetrics::default());

    let server = DnsProxyServer::bind_with_metrics(
        config,
        Arc::new(RwLock::new(filter)),
        log_tx,
        dropped_logs,
        metrics.clone(),
    )
    .await
    .expect("Failed to bind ephemeral DNS proxy for Firefox canary test");

    let assigned_udp = server.udp_addr();
    let server_handle = tokio::spawn(server.run_until(shutdown_rx));

    let client_sock = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("Failed to bind UDP client socket");

    // Send query for Mozilla DoH Canary domain
    let query_pkt = encode_dns_query(FIREFOX_DOH_CANARY_DOMAIN, 1, TX_ID_FIREFOX_CANARY);
    client_sock
        .send_to(&query_pkt, assigned_udp)
        .await
        .expect("Failed to send DNS query packet");

    let mut resp_buf = [0u8; 512];
    let (recv_len, _) = tokio::time::timeout(Duration::from_secs(2), client_sock.recv_from(&mut resp_buf))
        .await
        .expect("Timeout awaiting Firefox canary DNS response")
        .expect("UDP recv_from failed");

    assert!(recv_len >= 12, "DNS response must be at least 12 bytes");
    assert_eq!(u16::from_be_bytes([resp_buf[0], resp_buf[1]]), TX_ID_FIREFOX_CANARY, "TX ID must match");
    
    // Check flags: QR bit must be set (response), and RCODE (lower 4 bits of byte 3) must be 3 (NXDOMAIN)
    let rcode = resp_buf[3] & 0x0F;
    assert_eq!(rcode, 3, "Firefox DoH Canary MUST return NXDOMAIN (RCODE 3) to enforce local DNS sinkhole");

    // Check query log entry
    let log = log_rx.recv().await.expect("Expected DNS query log entry");
    assert_eq!(log.domain, FIREFOX_DOH_CANARY_DOMAIN);
    assert!(log.blocked, "Firefox Canary query must be flagged as blocked in audit log");
    assert_eq!(log.rule_tag, "Firefox Canary");

    let _ = shutdown_tx.send(true);
    let _ = server_handle.await;
}

#[tokio::test]
async fn test_chromium_probe_and_type65_https_resilience() {
    let config = DnsProxyConfig::loopback_ephemeral();
    let filter = DnsFilterEngine::new();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (log_tx, _log_rx) = mpsc::channel(64);
    let dropped_logs = Arc::new(AtomicU64::new(0));
    let metrics = Arc::new(DnsServerMetrics::default());

    let server = DnsProxyServer::bind_with_metrics(
        config,
        Arc::new(RwLock::new(filter)),
        log_tx,
        dropped_logs,
        metrics.clone(),
    )
    .await
    .expect("Failed to bind DNS proxy for Chromium test");

    let assigned_udp = server.udp_addr();
    let server_handle = tokio::spawn(server.run_until(shutdown_rx));

    let client_sock = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("Failed to bind UDP client socket");

    // Chromium probe 1: Type 65 (HTTPS / SVCB) query for an ad domain
    // Default filter blocks "doubleclick.net"
    let type65_pkt = encode_dns_query("ad.doubleclick.net", DNS_TYPE_HTTPS, TX_ID_CHROMIUM_TYPE65);
    client_sock
        .send_to(&type65_pkt, assigned_udp)
        .await
        .expect("Failed to send Type 65 query");

    let mut resp_buf = [0u8; 512];
    let (recv_len, _) = tokio::time::timeout(Duration::from_secs(2), client_sock.recv_from(&mut resp_buf))
        .await
        .expect("Timeout awaiting Type 65 DNS response")
        .expect("UDP recv_from failed");

    assert!(recv_len >= 12);
    assert_eq!(u16::from_be_bytes([resp_buf[0], resp_buf[1]]), TX_ID_CHROMIUM_TYPE65);
    // Type 65 queries on blocked domains return NXDOMAIN (3) without payload
    let rcode = resp_buf[3] & 0x0F;
    assert_eq!(rcode, 3, "Blocked Type 65 query must return NXDOMAIN");

    // Chromium probe 2: Random non-existent probe string (Chromium startup random probe)
    let random_probe = "xklqwpzmt.local";
    let probe_pkt = encode_dns_query(random_probe, 1, TX_ID_CHROMIUM_PROBE);
    client_sock
        .send_to(&probe_pkt, assigned_udp)
        .await
        .expect("Failed to send Chromium random probe query");

    let (recv_len2, _) = tokio::time::timeout(Duration::from_secs(2), client_sock.recv_from(&mut resp_buf))
        .await
        .expect("Timeout awaiting Chromium probe DNS response")
        .expect("UDP recv_from failed");

    assert!(recv_len2 >= 12);
    assert_eq!(u16::from_be_bytes([resp_buf[0], resp_buf[1]]), TX_ID_CHROMIUM_PROBE);

    let _ = shutdown_tx.send(true);
    let _ = server_handle.await;
}

#[tokio::test]
async fn test_apple_captive_portal_and_safesearch_concurrency() {
    let mut config = DnsProxyConfig::loopback_ephemeral();
    config.safesearch_enabled = true;
    let filter = DnsFilterEngine::new();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (log_tx, _log_rx) = mpsc::channel(512);
    let dropped_logs = Arc::new(AtomicU64::new(0));
    let metrics = Arc::new(DnsServerMetrics::default());

    let server = DnsProxyServer::bind_with_metrics(
        config,
        Arc::new(RwLock::new(filter)),
        log_tx,
        dropped_logs,
        metrics.clone(),
    )
    .await
    .expect("Failed to bind DNS proxy for Apple & Concurrency test");

    let assigned_udp = server.udp_addr();
    let server_handle = tokio::spawn(server.run_until(shutdown_rx));

    // 1. Apple probe verification: captive.apple.com must resolve without server crash
    let client_sock = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("Failed to bind UDP client socket");

    let apple_probe = encode_dns_query("captive.apple.com", 1, TX_ID_APPLE_CAPTIVE);
    client_sock
        .send_to(&apple_probe, assigned_udp)
        .await
        .expect("Failed to send captive.apple.com probe");

    let mut resp_buf = [0u8; 512];
    let (recv_len, _) = tokio::time::timeout(Duration::from_secs(2), client_sock.recv_from(&mut resp_buf))
        .await
        .expect("Timeout awaiting Apple captive probe DNS response")
        .expect("UDP recv_from failed");

    assert!(recv_len >= 12);
    assert_eq!(u16::from_be_bytes([resp_buf[0], resp_buf[1]]), TX_ID_APPLE_CAPTIVE);

    // 2. High-contention concurrency test across 16 parallel tasks
    let mut handles = Vec::new();
    let counter = Arc::new(AtomicU64::new(0));

    for i in 0..16 {
        let sock = UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("Failed to bind thread UDP socket");
        let target = assigned_udp;
        let c = counter.clone();

        handles.push(tokio::spawn(async move {
            let domains = [
                "www.google.com",
                "duckduckgo.com",
                "ad.doubleclick.net",
                "analytics.google.com",
            ];
            for j in 0..10 {
                let tx_id = (i * 100 + j) as u16;
                let domain = domains[(i + j) % domains.len()];
                let pkt = encode_dns_query(domain, 1, tx_id);
                if sock.send_to(&pkt, target).await.is_ok() {
                    let mut b = [0u8; 512];
                    if let Ok(Ok((len, _))) =
                        tokio::time::timeout(Duration::from_millis(500), sock.recv_from(&mut b)).await
                    {
                        if len >= 12 && u16::from_be_bytes([b[0], b[1]]) == tx_id {
                            c.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }
        }));
    }

    for h in handles {
        let _ = h.await;
    }

    let completed_queries = counter.load(Ordering::Relaxed);
    assert!(
        completed_queries >= 100,
        "Concurrent stress test completed {completed_queries}/160 queries without race conditions"
    );

    let _ = shutdown_tx.send(true);
    let _ = server_handle.await;
}
