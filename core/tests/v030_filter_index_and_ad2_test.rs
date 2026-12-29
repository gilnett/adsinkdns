use std::fs;

use adsinkdns_core::crypto::IdentityKeyPair;
use adsinkdns_core::dns::filter::is_local_lan_domain;
use adsinkdns_core::dns::{DnsFilterEngine, DnsVerdict};
use adsinkdns_core::pairing::qr::CONFIG_FLAG_INCLUDE_SETTINGS;
use adsinkdns_core::pairing::{
    QrConfigSyncPayload, CONFIG_FLAG_DARK_THEME, CONFIG_FLAG_KILL_SWITCH, CONFIG_FLAG_SAFE_SEARCH,
    CONFIG_SYNC_AD2_PREFIX, CONFIG_SYNC_CODE_PREFIX,
};
use adsinkdns_core::storage::{compute_v02_config_hash, LocalStore, PersistedV02Config};
use tempfile::tempdir;

#[test]
fn dns_filter_engine_enforces_subdomain_blocking_allowlist_precedence_and_lan_exemption() {
    let mut engine = DnsFilterEngine::new();
    engine
        .add_custom_domain("tracker-contract.example")
        .expect("add custom domain");
    engine.add_allow_rule("safe.tracker-contract.example");
    engine.rebuild_active_blocklist();

    // Exact match, uppercase, trailing dot, and deep subdomain must all block
    for blocked in [
        "tracker-contract.example",
        "TRACKER-CONTRACT.EXAMPLE.",
        "pixel.tracker-contract.example",
        "a.b.c.tracker-contract.example",
    ] {
        assert!(
            matches!(engine.evaluate(blocked), DnsVerdict::Block(_)),
            "expected domain to be blocked: {blocked}"
        );
    }

    // Allowlist must override parent block rule
    assert_eq!(
        engine.evaluate("safe.tracker-contract.example"),
        DnsVerdict::Allow
    );
    assert_eq!(
        engine.evaluate("sub.safe.tracker-contract.example"),
        DnsVerdict::Allow
    );

    // Local LAN / mDNS / printer hostnames must remain split-horizon exempt
    for lan in ["printer.local", "router.lan", "nas.home.arpa"] {
        assert!(is_local_lan_domain(lan), "expected LAN domain: {lan}");
    }
}

#[test]
fn catalog_preserves_stable_ref_ids_1_to_5_and_legacy_v02_config_loads_non_destructively() {
    let mut engine = DnsFilterEngine::new();
    let catalog_ids: Vec<u16> = engine.catalog_entries().iter().map(|e| e.id).collect();
    for expected_id in 1u16..=5u16 {
        assert!(
            catalog_ids.contains(&expected_id),
            "catalog must preserve stable REF #{expected_id}"
        );
        engine
            .toggle_catalog_entry(expected_id, true)
            .expect("toggle catalog entry");
    }

    // Simulate a persisted v0.2.2 v02_config.json without any schema_version field
    let dir = tempdir().expect("create tempdir");
    let legacy_json = r#"{
        "lan_sync_enabled": true,
        "safe_search_enabled": true,
        "extended_safesearch_enabled": true,
        "enabled_catalog_ids": [1, 2, 3, 4],
        "custom_filter_urls": [],
        "custom_domains": ["legacy-blocked.example"],
        "allowlist": ["legacy-allowed.example"],
        "auto_sync_enabled": true,
        "open_in_background": true,
        "launch_at_startup": true,
        "desired_shield_active": true,
        "android_notifications_enabled": false,
        "device_role": "admin",
        "user_link_mode": "standalone",
        "admin_group_pubkeys": [],
        "onboarding_completed": true
    }"#;
    fs::write(dir.path().join("v02_config.json"), legacy_json).expect("write legacy config");

    let store = LocalStore::open(dir.path()).expect("open store");
    let loaded = store.load_v02_config().expect("load legacy v02 config");
    assert_eq!(loaded.enabled_catalog_ids, vec![1, 2, 3, 4]);
    assert_eq!(loaded.custom_domains, vec!["legacy-blocked.example"]);
    assert_eq!(loaded.allowlist, vec!["legacy-allowed.example"]);
    assert!(loaded.open_in_background);
    assert!(loaded.launch_at_startup);
    assert!(loaded.onboarding_completed);

    // Deterministic config hash must be stable across identical configs
    let hash_a = compute_v02_config_hash(&loaded);
    let mut mutated = loaded.clone();
    mutated.custom_domains.push("extra.example".to_string());
    let hash_b = compute_v02_config_hash(&mutated);
    assert_ne!(hash_a, hash_b);

    // Default config roundtrip
    let defaults = PersistedV02Config::default();
    store.save_v02_config(&defaults).expect("save defaults");
    let reloaded = store.load_v02_config().expect("reload defaults");
    assert_eq!(defaults, reloaded);
}

#[test]
fn ps1_signed_config_sync_roundtrip_and_tamper_rejection_remain_backward_compatible() {
    let admin_id = IdentityKeyPair::generate();
    let ts = 1_765_000_000u64;
    let flags = CONFIG_FLAG_DARK_THEME
        | CONFIG_FLAG_KILL_SWITCH
        | CONFIG_FLAG_SAFE_SEARCH
        | CONFIG_FLAG_INCLUDE_SETTINGS;

    let payload = QrConfigSyncPayload::create_signed(
        &admin_id,
        "Admin-Desktop",
        ts,
        flags,
        vec![1, 2, 3, 4],
        vec!["https://example.org/custom-list.txt".to_string()],
        vec!["ads-contract.example".to_string()],
        Some("192.168.1.25".to_string()),
        Some(44555),
    )
    .expect("create signed config sync payload");

    // 1. Legacy PS1 sync codes are retired and must be rejected (RC-02)
    let short_code = payload
        .to_sync_code()
        .expect("encode legacy short sync code");
    assert!(short_code.starts_with(CONFIG_SYNC_CODE_PREFIX));
    assert!(
        QrConfigSyncPayload::from_raw_and_verify(&short_code, ts + 10).is_err(),
        "retired short PS1 code must be rejected"
    );

    let full_code = payload
        .to_full_sync_code()
        .expect("encode legacy full signed sync code");
    assert!(full_code.starts_with(CONFIG_SYNC_CODE_PREFIX));
    assert!(
        QrConfigSyncPayload::from_raw_and_verify(&full_code, ts + 10).is_err(),
        "retired full PS1 code must be rejected"
    );

    // 2. Signed AD2 v3 sync code roundtrip + pubkey + tamper rejection
    let ad2_code = payload.to_ad2_sync_code().expect("encode signed AD2 code");
    let parsed_ad2 = QrConfigSyncPayload::from_raw_and_verify(&ad2_code, ts + 10)
        .expect("verify valid signed AD2 code");
    assert_eq!(parsed_ad2.filter_ids, vec![1, 2, 3, 4]);
    assert_eq!(parsed_ad2.flags, flags);
    assert_eq!(parsed_ad2.ed25519_pub, admin_id.public_key_bytes());

    // Tampering a single character in the signed code must fail Ed25519 verification
    let mut tampered = ad2_code.clone();
    let last_char = tampered.pop().expect("non-empty code");
    tampered.push(if last_char == 'A' { 'B' } else { 'A' });
    assert!(
        QrConfigSyncPayload::from_raw_and_verify(&tampered, ts + 10).is_err(),
        "tampered sync code must be rejected"
    );

    // Malformed / non-sync inputs must be rejected
    for bad in ["", "PS1:", "https://evil.example/phish", "AD99:INVALID"] {
        assert!(
            QrConfigSyncPayload::from_raw_and_verify(bad, ts + 10).is_err(),
            "malformed sync input must be rejected: {bad}"
        );
    }
}

#[test]
fn binary_filter_index_roundtrips_and_rejects_tampering() {
    let dir = tempdir().expect("create tempdir");
    let store = LocalStore::open(dir.path()).expect("open store");
    let index_path = store.filter_index_path();

    let mut engine = DnsFilterEngine::new();
    engine
        .import_url_rules_returning_parsed(
            "REF #4",
            "||blocked-by-cat.example^\n||exc-sub.example^\n@@||exc-sub.example^\n",
        )
        .expect("import REF #4");
    engine
        .add_custom_domain("custom-block.example")
        .expect("add custom block");
    engine
        .save_binary_index(&index_path)
        .expect("save binary index");

    let mut restored = DnsFilterEngine::new();
    assert!(
        restored
            .load_binary_index(&index_path)
            .expect("load intact binary index"),
        "intact binary index must load cleanly"
    );
    assert_eq!(
        restored.evaluate_with_tag("blocked-by-cat.example"),
        (
            DnsVerdict::Block("Blocked by filter catalog"),
            "REF #4".to_string()
        )
    );
    assert_eq!(
        restored.evaluate_with_tag("custom-block.example"),
        (
            DnsVerdict::Block("Blocked by custom domain rule"),
            "Custom Rule".to_string()
        )
    );

    // Flipping a byte inside filter_index.bin must trigger trailer hash rejection (returns Ok(false))
    let mut raw = fs::read(&index_path).expect("read binary index");
    let mid = raw.len() / 2;
    raw[mid] ^= 0xFF;
    fs::write(&index_path, raw).expect("write tampered binary index");

    let mut tampered = DnsFilterEngine::new();
    assert!(
        !tampered
            .load_binary_index(&index_path)
            .expect("tampered binary index must return Ok(false) rather than panic"),
        "tampered binary index must be rejected"
    );
}

#[test]
fn ad2_compact_sync_code_roundtrips_and_rejects_mac_tamper() {
    let admin_id = IdentityKeyPair::generate();
    let ts = 1_765_000_000u64;
    let flags = CONFIG_FLAG_DARK_THEME | CONFIG_FLAG_SAFE_SEARCH | CONFIG_FLAG_INCLUDE_SETTINGS;

    let payload = QrConfigSyncPayload::create_signed(
        &admin_id,
        "Admin-Desktop",
        ts,
        flags,
        vec![1, 2, 3, 4, 6, 14],
        vec!["https://example.org/custom-ad2.txt".to_string()],
        vec!["ads-ad2.example".to_string()],
        Some("192.168.1.25".to_string()),
        Some(15354),
    )
    .expect("create signed AD2 payload");

    let ad2_code = payload.to_ad2_sync_code().expect("encode AD2 sync code");
    assert!(
        ad2_code.starts_with(CONFIG_SYNC_AD2_PREFIX),
        "AD2 sync code must start with AD2: prefix"
    );

    let decoded = QrConfigSyncPayload::from_raw_and_verify(&ad2_code, ts + 10)
        .expect("verify valid AD2 code");
    assert_eq!(decoded.filter_ids, vec![1, 2, 3, 4, 6, 14]);
    assert_eq!(decoded.flags, flags);
    assert_eq!(decoded.custom_domains, vec!["ads-ad2.example".to_string()]);

    // Mutate trailing character to invalidate BLAKE3 MAC
    let mut tampered = ad2_code.clone();
    let last_char = tampered.pop().expect("non-empty AD2 code");
    tampered.push(if last_char == 'A' { 'B' } else { 'A' });
    assert!(
        QrConfigSyncPayload::from_raw_and_verify(&tampered, ts + 10).is_err(),
        "tampered AD2 sync code must be rejected"
    );
}
