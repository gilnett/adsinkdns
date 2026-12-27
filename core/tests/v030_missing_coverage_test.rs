use std::net::IpAddr;

use adsinkdns_core::crypto::admin_auth::AdminAuthManager;
use adsinkdns_core::crypto::IdentityKeyPair;
use adsinkdns_core::net::{LanRouteFilter, RouteAction};
use adsinkdns_core::pairing::{QrConfigSyncPayload, CONFIG_FLAG_DARK_THEME};
use adsinkdns_core::storage::{LocalStore, TrustedPeer};
use adsinkdns_core::transfer::{EphemeralMessage, TransferClient, TransferServer};
use tempfile::tempdir;
use tokio::sync::mpsc;

#[test]
fn local_store_admin_vault_and_session_roundtrip() {
    let dir = tempdir().expect("create tempdir");
    let store = LocalStore::open(dir.path()).expect("open store");
    let id = IdentityKeyPair::generate();

    assert!(store
        .load_admin_vault()
        .expect("load empty vault")
        .is_none());
    assert!(store
        .load_admin_session()
        .expect("load empty session")
        .is_none());

    let mut mgr = AdminAuthManager::new();
    let enc_vault = mgr
        .setup_admin(
            "AdminUser",
            "admin@example.org",
            "Str0ngPass!",
            &id,
            true,
            1_765_000_000,
        )
        .expect("setup admin account");

    store
        .save_admin_vault(&enc_vault)
        .expect("save encrypted admin vault");
    let loaded_vault = store
        .load_admin_vault()
        .expect("load saved vault")
        .expect("vault must exist");
    assert_eq!(loaded_vault, enc_vault);

    let unlocked = mgr
        .unlock_with_password(&loaded_vault, "Str0ngPass!", &loaded_vault.device_id)
        .expect("unlock admin vault");
    let tok = mgr
        .seal_session_token(&unlocked, &id)
        .expect("seal session token");
    store
        .save_admin_session(&tok)
        .expect("save admin session token");
    let loaded_tok = store
        .load_admin_session()
        .expect("load saved session")
        .expect("session token must exist");
    assert_eq!(loaded_tok, tok);

    store.delete_admin_session().expect("delete admin session");
    assert!(store
        .load_admin_session()
        .expect("load deleted session")
        .is_none());

    store.delete_admin_vault().expect("delete admin vault");
    assert!(store
        .load_admin_vault()
        .expect("load deleted vault")
        .is_none());
}

#[test]
fn lan_route_filter_covers_rfc1918_loopback_link_local_ula_and_public_ips() {
    let direct_ips = [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.50",
        "169.254.10.20",
        "224.0.0.251",
        "::1",
        "fe80::1",
        "fc00::1",
        "fd12:3456:789a::1",
        "ff02::fb",
    ];
    for raw in direct_ips {
        let ip: IpAddr = raw.parse().expect("valid IP");
        assert_eq!(
            LanRouteFilter::evaluate_destination(&ip),
            RouteAction::DirectBypass,
            "expected DirectBypass for {raw}"
        );
    }

    let intercepted_ips = [
        "1.1.1.1",
        "8.8.8.8",
        "93.184.216.34",
        "2606:4700:4700::1111",
    ];
    for raw in intercepted_ips {
        let ip: IpAddr = raw.parse().expect("valid IP");
        assert_eq!(
            LanRouteFilter::evaluate_destination(&ip),
            RouteAction::InterceptAndFilter,
            "expected InterceptAndFilter for {raw}"
        );
    }
}

#[test]
fn config_sync_ttl_enforces_exact_180s_boundary_deterministically() {
    let id = IdentityKeyPair::generate();
    let t0 = 1_765_000_000u64;

    let payload = QrConfigSyncPayload::create_signed(
        &id,
        "Clock-Admin",
        t0,
        CONFIG_FLAG_DARK_THEME,
        vec![1, 2],
        vec![],
        vec![],
        None,
        None,
    )
    .expect("create signed payload");
    let raw_json = payload.to_json().expect("serialize payload");

    // Valid at t0 and t0 + 180s
    assert!(QrConfigSyncPayload::from_raw_and_verify(&raw_json, t0).is_ok());
    assert!(QrConfigSyncPayload::from_raw_and_verify(&raw_json, t0 + 180).is_ok());
    // Expired at t0 + 181s
    assert!(QrConfigSyncPayload::from_raw_and_verify(&raw_json, t0 + 181).is_err());
}

#[tokio::test]
async fn transfer_server_and_client_exchange_ephemeral_message_roundtrip() {
    let server_dir = tempdir().expect("server tempdir");
    let store = LocalStore::open(server_dir.path()).expect("open store");
    let server_id = IdentityKeyPair::generate();
    let client_id = IdentityKeyPair::generate();
    store
        .upsert_trusted_peer(TrustedPeer {
            dev_id: "test-ephemeral-client".into(),
            dev_name: "Test-Client".into(),
            pk_hex: client_id
                .public_key_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect(),
            paired_at_unix: 1_765_000_000,
            last_ip: "127.0.0.1".into(),
            last_port: 15354,
        })
        .expect("register trusted peer");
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

    let client = TransferClient::connect(addr, client_id, None)
        .await
        .expect("connect transfer client");
    let msg = EphemeralMessage::text("Local encrypted ping").with_ttl(60);
    let expected_body = msg.body.clone();
    client
        .send_ephemeral_message(msg)
        .await
        .expect("send ephemeral message");

    let received = server_task
        .await
        .expect("join server task")
        .expect("receive ephemeral message");
    assert_eq!(received.body, expected_body);
    assert_eq!(received.ttl_secs, 60);
}
