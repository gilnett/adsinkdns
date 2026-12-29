use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::atomic::Ordering;
use std::thread;

use adsinkdns_core::crypto::IdentityKeyPair;
use adsinkdns_core::pairing::QrConfigSyncPayload;
use adsinkdns_core::storage::TrustedPeer;

use super::*;

#[test]
fn rc03_send_config_to_lan_peer_must_not_auto_trust_unpaired_peer() {
    let admin_dir = tempfile::tempdir().expect("admin tempdir");
    let admin = global_runtime()
        .block_on(init_engine_inner(
            admin_dir.path().to_string_lossy().to_string(),
            "Admin-PC".to_string(),
            0,
        ))
        .expect("init admin");
    *admin.device_role.write().unwrap() = "admin".to_string();
    admin.onboarding_completed.store(true, Ordering::Relaxed);
    admin.lan_sync_enabled.store(true, Ordering::Relaxed);

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock peer");
    let port = listener.local_addr().unwrap().port();
    let server_handle = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            let _ = stream.write_all(b"OK:1\n");
            let _ = stream.flush();
        }
    });

    let rogue_pk = "ab".repeat(32);
    let _ = send_config_to_lan_peer_inner(
        &admin,
        "127.0.0.1".to_string(),
        port,
        "Rogue-Peer".to_string(),
        rogue_pk.clone(),
    );
    let _ = server_handle.join();

    let found = admin
        .store
        .find_trusted_peer_by_pk(&rogue_pk)
        .expect("load trusted_peers");
    assert!(
        found.is_none(),
        "send_config_to_lan_peer_inner must NEVER auto-upsert an unauthenticated peer into trusted_peers.json on TCP OK"
    );
}

#[test]
fn rc03_admin_must_reject_lan_config_push_from_trusted_user_device() {
    let admin_dir = tempfile::tempdir().expect("admin tempdir");
    let user_dir = tempfile::tempdir().expect("user tempdir");

    let admin = global_runtime()
        .block_on(init_engine_inner(
            admin_dir.path().to_string_lossy().to_string(),
            "Admin-PC".to_string(),
            0,
        ))
        .expect("init admin");
    let user = global_runtime()
        .block_on(init_engine_inner(
            user_dir.path().to_string_lossy().to_string(),
            "Supervised-User".to_string(),
            0,
        ))
        .expect("init user");

    *admin.device_role.write().unwrap() = "admin".to_string();
    admin.onboarding_completed.store(true, Ordering::Relaxed);
    admin.lan_sync_enabled.store(true, Ordering::Relaxed);

    let user_pk = user.identity.read().unwrap().public_key_hex();
    let now = now_unix_secs();
    admin
        .store
        .upsert_trusted_peer(TrustedPeer {
            dev_id: user.dev_id_str(),
            dev_name: "Supervised-User".to_string(),
            pk_hex: user_pk,
            last_ip: "127.0.0.1".to_string(),
            last_port: 15354,
            paired_at_unix: now,
        })
        .expect("upsert trusted user");

    let admin_port = start_lan_sync_services(&admin, 0).expect("start admin lan tcp");
    let bound_admin_port = admin.lan_tcp_port.lock().unwrap().unwrap_or(admin_port);

    let rogue_payload = QrConfigSyncPayload::create_signed(
        &user.identity.read().unwrap(),
        "Supervised-User",
        now,
        0,
        vec![],
        vec![],
        vec!["evil-allow.example".to_string()],
        Some("192.168.1.50".to_string()),
        Some(bound_admin_port),
    )
    .expect("create_signed");
    let line = format!("{}\n", serde_json::to_string(&rogue_payload).unwrap());

    let mut stream =
        std::net::TcpStream::connect(("127.0.0.1", bound_admin_port)).expect("connect admin tcp");
    stream.write_all(line.as_bytes()).expect("write payload");
    stream.flush().expect("flush");

    let mut reader = BufReader::new(stream);
    let mut ack = String::new();
    let _ = reader.read_line(&mut ack);

    assert!(
        !ack.starts_with("OK:"),
        "Admin device must reject LAN config overwrite from a non-Admin trusted User peer, got: {ack}"
    );
    let _ = global_runtime().block_on(shutdown_inner(&admin));
}

#[test]
fn rc02_unpinned_user_lan_sync_must_fail_closed_on_spoofed_admin_name() {
    let user_dir = tempfile::tempdir().expect("user tempdir");
    let user = global_runtime()
        .block_on(init_engine_inner(
            user_dir.path().to_string_lossy().to_string(),
            "User-Phone".to_string(),
            0,
        ))
        .expect("init user");

    *user.device_role.write().unwrap() = "user".to_string();
    user.onboarding_completed.store(true, Ordering::Relaxed);
    user.lan_sync_enabled.store(true, Ordering::Relaxed);
    *user.last_sync_peer_name.lock().unwrap() = Some("Family-Admin".to_string());
    *user.last_sync_peer_id.lock().unwrap() = None;

    let user_port = start_lan_sync_services(&user, 0).expect("start user lan tcp");
    let bound_user_port = user.lan_tcp_port.lock().unwrap().unwrap_or(user_port);

    let attacker = IdentityKeyPair::generate();
    let now = now_unix_secs();
    let forged = QrConfigSyncPayload::create_signed(
        &attacker,
        "Family-Admin",
        now,
        0,
        vec![],
        vec![],
        vec!["attacker-allow.example".to_string()],
        Some("192.168.1.50".to_string()),
        Some(bound_user_port),
    )
    .expect("create_signed");
    let line = format!("{}\n", serde_json::to_string(&forged).unwrap());

    let mut stream =
        std::net::TcpStream::connect(("127.0.0.1", bound_user_port)).expect("connect user tcp");
    stream.write_all(line.as_bytes()).expect("write forged");
    stream.flush().expect("flush");

    let mut reader = BufReader::new(stream);
    let mut ack = String::new();
    let _ = reader.read_line(&mut ack);

    assert!(
        !ack.starts_with("OK:"),
        "handle_incoming_lan_sync must fail closed when no Ed25519 Admin key is pinned, got: {ack}"
    );
    let _ = global_runtime().block_on(shutdown_inner(&user));
}

#[test]
fn rc04_rc05_managed_user_and_locked_admin_cannot_reset_or_toggle_filters() {
    let dir = tempfile::tempdir().expect("tempdir");
    let engine = global_runtime()
        .block_on(init_engine_inner(
            dir.path().to_string_lossy().to_string(),
            "Managed-Device".to_string(),
            0,
        ))
        .expect("init");

    let _ = setup_admin_account_inner(
        &engine,
        "Admin".to_string(),
        "admin@example.org".to_string(),
        "Str0ngPass!123".to_string(),
        false,
    )
    .expect("setup admin");
    let _ = lock_admin_inner(&engine).expect("lock admin");

    assert!(
        reset_app_state_inner(&engine).is_err(),
        "Locked Admin must not allow reset_app_state_inner"
    );
    assert!(
        toggle_filter_list_inner(&engine, 1, false).is_err(),
        "Locked Admin must not allow toggle_filter_list_inner"
    );
    assert!(
        add_dns_allow_rule_inner(&engine, "ads.example.com".to_string()).is_err(),
        "Locked Admin must not allow add_dns_allow_rule_inner"
    );
}

#[test]
fn rc08_catalog_lists_6_to_14_persist_across_restart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().to_string_lossy().to_string();

    {
        let engine = global_runtime()
            .block_on(init_engine_inner(
                data_dir.clone(),
                "Desktop".to_string(),
                0,
            ))
            .expect("init 1");
        let _ = toggle_filter_list_inner(&engine, 6, true).expect("enable #6");
        let _ = toggle_filter_list_inner(&engine, 10, true).expect("enable #10");
        let _ = global_runtime().block_on(shutdown_inner(&engine));
    }

    let engine2 = global_runtime()
        .block_on(init_engine_inner(data_dir, "Desktop".to_string(), 0))
        .expect("init 2");
    let dash = get_dashboard_state_inner(&engine2).expect("dashboard");
    let list6 = dash
        .filter_catalog
        .iter()
        .find(|c| c.id == 6)
        .expect("list 6");
    let list10 = dash
        .filter_catalog
        .iter()
        .find(|c| c.id == 10)
        .expect("list 10");
    assert!(
        list6.enabled,
        "Catalog list #6 (HaGeZi) must remain enabled after restart"
    );
    assert!(
        list10.enabled,
        "Catalog list #10 (URLHaus) must remain enabled after restart"
    );
}

fn pick_free_loopback_port() -> u16 {
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind ephemeral loopback port");
    sock.local_addr().expect("local_addr").port()
}

#[test]
fn rc09_safesearch_toggle_updates_running_proxy_live() {
    let dir = tempfile::tempdir().expect("tempdir");
    let test_port = pick_free_loopback_port();
    let engine = global_runtime()
        .block_on(init_engine_inner(
            dir.path().to_string_lossy().to_string(),
            "Desktop".to_string(),
            test_port,
        ))
        .expect("init");

    let _ = set_safesearch_enabled_inner(&engine, false).expect("safesearch off");
    let _ = global_runtime()
        .block_on(start_protection_inner(&engine))
        .expect("start protection");

    let dash = get_dashboard_state_inner(&engine).expect("dashboard");
    let bound_port: u16 = dash
        .dns_listen_addr
        .rsplit(':')
        .next()
        .and_then(|p| p.parse().ok())
        .unwrap_or(0);
    assert_eq!(
        bound_port, test_port,
        "DNS proxy must bind the test's own ephemeral port, never a fallback host port"
    );

    let _ = set_safesearch_enabled_inner(&engine, true).expect("safesearch on");

    let mut query = vec![
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    for label in ["www", "google", "com"] {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0x00);
    query.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);

    let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind client");
    sock.set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .expect("timeout");
    sock.send_to(&query, ("127.0.0.1", bound_port))
        .expect("send dns query");
    let mut buf = [0u8; 512];
    let (n, _) = sock.recv_from(&mut buf).expect("recv dns reply");

    let dash_after = get_dashboard_state_inner(&engine).expect("dashboard after query");
    let vip = [216u8, 239, 38, 120];
    let has_safesearch_vip = buf[..n].windows(4).any(|w| w == vip);
    let _ = global_runtime().block_on(shutdown_inner(&engine));
    assert!(
        dash_after.total_queries >= 1,
        "Query must be processed by this test engine instance (prevents false-pass against a running host app)"
    );
    assert!(
        has_safesearch_vip,
        "Toggling SafeSearch ON at runtime must immediately return Google SafeSearch VIP 216.239.38.120 without restarting the proxy"
    );
}
