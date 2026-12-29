use std::net::IpAddr;
use std::sync::{Arc, RwLock};

use adsinkdns_core::crypto::admin_auth::{
    AdminAuthManager, AdminElevationRequest, ElevationCompletionParams,
};
use adsinkdns_core::crypto::IdentityKeyPair;
use adsinkdns_core::dns::filter::{validate_custom_filter_url, DnsFilterEngine, DnsVerdict};
use adsinkdns_core::dns::server::{DnsProxyConfig, DnsProxyServer};
use adsinkdns_core::net::{LanRouteFilter, RouteAction};
use adsinkdns_core::pairing::{
    QrConfigSyncPayload, CONFIG_FLAG_DARK_THEME, CONFIG_FLAG_SAFE_SEARCH,
};
use adsinkdns_core::storage::{compute_v02_config_hash, LocalStore, PersistedV02Config};
use adsinkdns_core::transfer::{EphemeralMessage, TransferClient, TransferServer};
use tempfile::tempdir;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};

#[test]
fn admin_2fa_rejects_all_zero_x25519_and_unseal_restores_is_admin() {
    let admin_id = IdentityKeyPair::generate();
    let req_id = IdentityKeyPair::generate();
    let ts = 1_765_000_000u64;

    let mut admin_mgr = AdminAuthManager::new();
    let enc_vault = admin_mgr
        .setup_admin(
            "Admin",
            "admin@example.org",
            "Str0ngPass!",
            &admin_id,
            true,
            ts,
        )
        .expect("setup admin");
    let vault = admin_mgr
        .unlock_with_password(&enc_vault, "Str0ngPass!", &enc_vault.device_id)
        .expect("unlock admin");

    // 1. unseal_session_token on a fresh manager must restore is_admin = true
    let tok = admin_mgr
        .seal_session_token(&vault, &admin_id)
        .expect("seal session token");
    let mut fresh_mgr = AdminAuthManager::new();
    fresh_mgr
        .unseal_session_token(&tok, &admin_id, &enc_vault.device_id)
        .expect("unseal session token");
    assert!(
        fresh_mgr.is_admin,
        "unseal_session_token must restore is_admin = true"
    );

    // 2. Non-contributory [0u8; 32] requester_ephemeral_pk must be rejected in approve_elevation_2fa
    let (mut req, _sk) = AdminAuthManager::new()
        .create_elevation_request(&req_id, "admin@example.org", "Str0ngPass!")
        .expect("create elevation request");
    // Re-sign a forged request with all-zero ephemeral X25519 public key
    req.requester_ephemeral_pk = [0u8; 32];
    let mut buf = Vec::new();
    buf.extend_from_slice(b"adsinkdns-admin-elev-req-v1:");
    buf.extend_from_slice(req.requester_device_id.as_bytes());
    buf.push(0);
    buf.extend_from_slice(&req.requester_pubkey);
    buf.extend_from_slice(&req.requester_ephemeral_pk);
    buf.extend_from_slice(req.email.as_bytes());
    buf.push(0);
    buf.extend_from_slice(&req.password_commitment);
    buf.extend_from_slice(&req.nonce);
    req.signature = req_id.sign(&buf).to_vec();

    let approve_res = admin_mgr.approve_elevation_2fa(&admin_id, &req, &vault, ts + 1);
    assert!(
        approve_res.is_err(),
        "approve_elevation_2fa must reject all-zero non-contributory X25519 public key"
    );
}

#[test]
fn admin_2fa_complete_rejects_when_admin_group_pubkeys_is_empty() {
    let admin_id = IdentityKeyPair::generate();
    let req_id = IdentityKeyPair::generate();
    let ts = 1_765_000_000u64;

    let mut admin_mgr = AdminAuthManager::new();
    let enc_vault = admin_mgr
        .setup_admin(
            "Admin",
            "admin@example.org",
            "Str0ngPass!",
            &admin_id,
            true,
            ts,
        )
        .expect("setup admin");
    let vault = admin_mgr
        .unlock_with_password(&enc_vault, "Str0ngPass!", &enc_vault.device_id)
        .expect("unlock admin");

    let mut req_mgr = AdminAuthManager::new();
    let (req, req_eph_sk): (AdminElevationRequest, [u8; 32]) = req_mgr
        .create_elevation_request(&req_id, "admin@example.org", "Str0ngPass!")
        .expect("create req");
    let (approval, code_2fa) = admin_mgr
        .approve_elevation_2fa(&admin_id, &req, &vault, ts + 1)
        .expect("approve valid 2FA");

    // req_mgr has empty admin_group_pubkeys: completing without a pinned group must fail!
    let res = req_mgr.complete_elevation_2fa(
        &approval,
        ElevationCompletionParams {
            code_2fa: &code_2fa,
            email: "admin@example.org",
            password: "Str0ngPass!",
            requester_identity: &req_id,
            requester_ephemeral_sk: &req_eph_sk,
        },
        ts + 5,
    );
    assert!(
        res.is_err(),
        "complete_elevation_2fa must reject when admin_group_pubkeys is empty"
    );
}

#[test]
fn ps1_short_and_full_sync_codes_preserve_allowlist_and_reject_zero_pubkey_json() {
    let id = IdentityKeyPair::generate();
    let ts = 1_765_000_000u64;
    let flags = CONFIG_FLAG_DARK_THEME | CONFIG_FLAG_SAFE_SEARCH;

    let payload = QrConfigSyncPayload::create_signed(
        &id,
        "Admin-Desktop",
        ts,
        flags,
        vec![1, 2, 3, 4],
        vec!["https://example.org/list.txt".to_string()],
        vec!["ads.example".to_string()],
        None,
        None,
    )
    .expect("create signed payload")
    .with_allowlist_domains(&id, vec!["allowed-partner.example".to_string()])
    .expect("attach allowlist");

    // Retired PS1: codes must be rejected (RC-02 PS1 sunset)
    let short_code = payload.to_sync_code().expect("encode legacy short PS1");
    assert!(QrConfigSyncPayload::from_raw_and_verify(&short_code, ts + 5).is_err());

    let full_code = payload.to_full_sync_code().expect("encode legacy full PS1");
    assert!(QrConfigSyncPayload::from_raw_and_verify(&full_code, ts + 5).is_err());

    // Signed AD2: v3 code must preserve allowlist and Ed25519 signature
    let ad2_code = payload.to_ad2_sync_code().expect("encode signed AD2");
    let decoded_ad2 = QrConfigSyncPayload::from_raw_and_verify(&ad2_code, ts + 5)
        .expect("signed AD2 with allowlist must verify");
    assert_eq!(
        decoded_ad2.allowlist_domains,
        vec!["allowed-partner.example".to_string()]
    );
    assert_ne!(decoded_ad2.ed25519_pub, [0u8; 32]);

    // Forged JSON payload with all-zero ed25519_pub must be rejected
    let mut forged = decoded_ad2.clone();
    forged.ed25519_pub = [0u8; 32];
    let forged_json = forged.to_json().expect("serialize forged json");
    assert!(
        QrConfigSyncPayload::from_raw_and_verify(&forged_json, ts + 5).is_err(),
        "JSON sync payload with all-zero ed25519_pub must be rejected"
    );
}

#[test]
fn dns_filter_custom_rule_overrides_subdomain_catalog_exception_and_rejects_tld() {
    let mut engine = DnsFilterEngine::new();
    engine
        .import_url_rules_returning_parsed(
            "REF #4",
            "||sub.partner-block.example^\n@@||sub.partner-block.example^\n",
        )
        .expect("import REF #4");
    engine
        .add_custom_domain("partner-block.example")
        .expect("add parent custom block");
    engine.rebuild_active_blocklist();

    let (verdict, tag) = engine.evaluate_with_tag("sub.partner-block.example");
    assert!(
        matches!(verdict, DnsVerdict::Block(_)),
        "parent Custom Rule must override subdomain REF #4 exception"
    );
    assert_eq!(tag, "Custom Rule");

    // add_block_rule must reject bare TLDs and localhost
    engine.add_block_rule("com");
    engine.add_block_rule("localhost");
    assert_eq!(
        engine.evaluate("example.com"),
        DnsVerdict::Allow,
        "bare TLD 'com' must not be accepted by add_block_rule"
    );
    assert_eq!(
        engine.evaluate("localhost"),
        DnsVerdict::Allow,
        "'localhost' must not be accepted by add_block_rule"
    );
}

#[test]
fn validate_custom_filter_url_blocks_loopback_rfc1918_and_accepts_query_and_uppercase_https() {
    for ssrf in [
        "https://127.0.0.1/list.txt",
        "https://192.168.1.1/list.txt",
        "https://10.0.0.1/list.txt",
        "https://169.254.169.254/latest/meta-data",
        "https://[::1]/list.txt",
        "https://localhost/list.txt",
    ] {
        assert!(
            validate_custom_filter_url(ssrf).is_err(),
            "validate_custom_filter_url must reject SSRF target: {ssrf}"
        );
    }

    assert!(
        validate_custom_filter_url("HTTPS://example.org/lists/ads.txt").is_ok(),
        "validate_custom_filter_url must accept uppercase HTTPS"
    );
    assert!(
        validate_custom_filter_url("HTTPS://example.org/lists/ads.txt?v=2").is_err(),
        "validate_custom_filter_url must reject query strings on user-supplied custom URLs (RC-16)"
    );
}

#[test]
fn compute_v02_config_hash_changes_on_extended_safesearch_toggle() {
    let cfg_a = PersistedV02Config {
        extended_safesearch_enabled: false,
        ..Default::default()
    };
    let mut cfg_b = cfg_a.clone();
    cfg_b.extended_safesearch_enabled = true;

    assert_ne!(
        compute_v02_config_hash(&cfg_a),
        compute_v02_config_hash(&cfg_b),
        "toggling extended_safesearch_enabled must change config_hash"
    );
}

#[test]
fn lan_route_filter_bypasses_ipv4_mapped_ipv6_cgnat_and_unspecified() {
    for raw in ["::ffff:192.168.1.1", "100.64.0.1", "0.0.0.0", "::"] {
        let ip: IpAddr = raw.parse().expect("valid IP");
        assert_eq!(
            LanRouteFilter::evaluate_destination(&ip),
            RouteAction::DirectBypass,
            "LanRouteFilter must DirectBypass {raw}"
        );
    }
}

#[tokio::test]
async fn transfer_server_rejects_untrusted_peer_identity() {
    let server_dir = tempdir().expect("server tempdir");
    let store = LocalStore::open(server_dir.path()).expect("open store");
    // Store has ZERO trusted peers!
    let server_id = IdentityKeyPair::generate();
    let untrusted_client_id = IdentityKeyPair::generate();
    let (tx, _rx) = mpsc::channel(8);

    let server = TransferServer::bind(
        "127.0.0.1:0",
        server_id,
        server_dir.path().join("inbox"),
        store,
        tx,
    )
    .await
    .expect("bind transfer server");
    let addr = server.local_addr();

    let server_task = tokio::spawn(async move { server.recv_ephemeral_message().await });

    let client_res = TransferClient::connect(addr, untrusted_client_id, None).await;
    if let Ok(client) = client_res {
        let _ = client
            .send_ephemeral_message(EphemeralMessage::text("unauthorized"))
            .await;
    }

    let server_res = server_task.await.expect("join server task");
    assert!(
        server_res.is_err(),
        "TransferServer must reject an untrusted peer not present in LocalStore"
    );
}

#[tokio::test]
async fn dns_proxy_local_domain_never_leaks_to_public_upstreams() {
    // Bind a mock "public" upstream socket that counts any leaked packets
    let mock_public = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind mock public upstream");
    let mock_public_addr = mock_public.local_addr().expect("mock public addr");

    let mut cfg = DnsProxyConfig::loopback_with_port(0);
    cfg.local_upstreams = vec![]; // No local router available
    cfg.upstream_servers = vec![mock_public_addr];

    let filter = Arc::new(RwLock::new(DnsFilterEngine::new()));
    let (log_tx, _log_rx) = mpsc::channel(16);
    let dropped = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let server = DnsProxyServer::bind_with_shared_filter(cfg, filter, log_tx, dropped)
        .await
        .expect("bind dns proxy");
    let udp_addr = server.udp_addr();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let srv_handle = tokio::spawn(async move {
        let _ = server.run_until(shutdown_rx).await;
    });

    // Build a minimal A query for "printer.local"
    let mut query = vec![
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    query.push(7);
    query.extend_from_slice(b"printer");
    query.push(5);
    query.extend_from_slice(b"local");
    query.push(0);
    query.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);

    let client = UdpSocket::bind("127.0.0.1:0").await.expect("client sock");
    client.send_to(&query, udp_addr).await.expect("send query");
    let mut resp = [0u8; 512];
    let _ = tokio::time::timeout(
        std::time::Duration::from_millis(500),
        client.recv_from(&mut resp),
    )
    .await;

    // Mock public upstream must NOT have received any packet for printer.local!
    let mut leaked = [0u8; 512];
    let leak_res = tokio::time::timeout(
        std::time::Duration::from_millis(150),
        mock_public.recv_from(&mut leaked),
    )
    .await;

    let _ = shutdown_tx.send(true);
    let _ = srv_handle.await;

    assert!(
        leak_res.is_err(),
        "printer.local query leaked to public upstream_servers!"
    );
}

#[tokio::test]
async fn ddr_resolver_arpa_returns_nxdomain_to_prevent_browser_auto_doh() {
    let mock_public = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind mock public upstream");
    let mock_public_addr = mock_public.local_addr().expect("mock public addr");

    let mut cfg = DnsProxyConfig::loopback_with_port(0);
    cfg.upstream_servers = vec![mock_public_addr];

    let filter = Arc::new(RwLock::new(DnsFilterEngine::new()));
    let (log_tx, _log_rx) = mpsc::channel(16);
    let dropped = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let server = DnsProxyServer::bind_with_shared_filter(cfg, filter, log_tx, dropped)
        .await
        .expect("bind dns proxy");
    let udp_addr = server.udp_addr();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let srv_handle = tokio::spawn(async move {
        let _ = server.run_until(shutdown_rx).await;
    });

    // Build SVCB (TYPE 64) query for "_dns.resolver.arpa" (RFC 9462 DDR)
    let mut query = vec![
        0x44, 0x52, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    query.push(4);
    query.extend_from_slice(b"_dns");
    query.push(8);
    query.extend_from_slice(b"resolver");
    query.push(4);
    query.extend_from_slice(b"arpa");
    query.push(0);
    query.extend_from_slice(&[0x00, 0x40, 0x00, 0x01]); // TYPE 64 (SVCB), CLASS IN

    let client = UdpSocket::bind("127.0.0.1:0").await.expect("client sock");
    client
        .send_to(&query, udp_addr)
        .await
        .expect("send DDR query");
    let mut resp = [0u8; 512];
    let (n, _) = tokio::time::timeout(
        std::time::Duration::from_millis(500),
        client.recv_from(&mut resp),
    )
    .await
    .expect("DDR response timeout")
    .expect("DDR recv");

    let _ = shutdown_tx.send(true);
    let _ = srv_handle.await;

    assert!(n >= 12);
    let rcode = resp[3] & 0x0F;
    assert_eq!(
        rcode, 3,
        "_dns.resolver.arpa (RFC 9462 DDR) must return NXDOMAIN (RCODE 3) without forwarding"
    );
}
