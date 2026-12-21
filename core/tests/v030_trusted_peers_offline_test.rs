use adsinkdns_core::storage::{LocalStore, TrustedPeer};
use tempfile::tempdir;

#[test]
fn trusted_peers_persist_deduplicate_and_remove_cleanly_for_offline_display() {
    let dir = tempdir().expect("create tempdir");
    let store = LocalStore::open(dir.path()).expect("open store");

    assert!(
        store.load_trusted_peers().expect("load empty").is_empty(),
        "new store must start with zero trusted peers"
    );

    let phone_v1 = TrustedPeer {
        dev_id: "dev_aabbccddeeff".to_string(),
        dev_name: "Android-Phone".to_string(),
        pk_hex: "01".repeat(32),
        last_ip: "192.168.1.40".to_string(),
        last_port: 15354,
        paired_at_unix: 1_765_000_100,
    };
    store
        .upsert_trusted_peer(phone_v1)
        .expect("upsert initial peer");

    // Re-syncing the same dev_id with a new IP / timestamp must update in place (no duplicate)
    let phone_v2 = TrustedPeer {
        dev_id: "dev_aabbccddeeff".to_string(),
        dev_name: "Android-Phone".to_string(),
        pk_hex: "01".repeat(32),
        last_ip: "192.168.1.55".to_string(),
        last_port: 15354,
        paired_at_unix: 1_765_000_500,
    };
    let updated = store
        .upsert_trusted_peer(phone_v2)
        .expect("upsert updated peer");
    assert_eq!(updated.len(), 1);
    assert_eq!(updated[0].last_ip, "192.168.1.55");
    assert_eq!(updated[0].paired_at_unix, 1_765_000_500);

    // Reopening the store must preserve persisted paired peers for Offline display
    let reopened = LocalStore::open(dir.path()).expect("reopen store");
    let loaded = reopened.load_trusted_peers().expect("reload peers");
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].dev_id, "dev_aabbccddeeff");
    assert_eq!(loaded[0].last_ip, "192.168.1.55");

    // Explicit Admin removal must delete the peer so it never reappears as Offline
    assert!(
        reopened
            .remove_trusted_peer("dev_aabbccddeeff")
            .expect("remove trusted peer")
    );
    assert!(
        reopened
            .load_trusted_peers()
            .expect("load after remove")
            .is_empty()
    );
}
