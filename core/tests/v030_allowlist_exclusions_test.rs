use adsinkdns_core::dns::{DnsFilterEngine, DnsVerdict};
use adsinkdns_core::storage::{LocalStore, PersistedDnsRules};
use tempfile::tempdir;

#[test]
fn allowlist_overrides_blocked_domain_and_subdomains_and_restores_block_on_removal() {
    let mut engine = DnsFilterEngine::new();
    engine
        .add_custom_domain("blocked-site.example")
        .expect("add custom blocked domain");
    engine.rebuild_active_blocklist();

    assert!(matches!(
        engine.evaluate("blocked-site.example"),
        DnsVerdict::Block(_)
    ));
    assert!(matches!(
        engine.evaluate("cdn.blocked-site.example"),
        DnsVerdict::Block(_)
    ));

    // Adding root domain to allowlist must override block for both root and subdomains
    engine.add_allow_rule("blocked-site.example");
    assert_eq!(engine.evaluate("blocked-site.example"), DnsVerdict::Allow);
    assert_eq!(
        engine.evaluate("cdn.blocked-site.example"),
        DnsVerdict::Allow
    );
    assert_eq!(
        engine.evaluate("a.b.blocked-site.example"),
        DnsVerdict::Allow
    );
    assert!(engine
        .allowlist_rules()
        .contains(&"blocked-site.example".to_string()));

    // Removing from allowlist must immediately restore blocking
    assert!(engine.remove_allow_rule("blocked-site.example"));
    assert!(matches!(
        engine.evaluate("blocked-site.example"),
        DnsVerdict::Block(_)
    ));
    assert!(matches!(
        engine.evaluate("cdn.blocked-site.example"),
        DnsVerdict::Block(_)
    ));
}

#[test]
fn allowlist_persists_across_local_store_restarts() {
    let dir = tempdir().expect("create tempdir");
    let store = LocalStore::open(dir.path()).expect("open store");

    let mut engine = DnsFilterEngine::new();
    engine.add_allow_rule("allowed-site.example");
    engine.add_allow_rule("media.allowed-other.example");

    let persisted = PersistedDnsRules::from_engine(&engine, Some(53), true);
    store.save_dns_rules(&persisted).expect("save dns rules");

    let reloaded = store.load_dns_rules().expect("load dns rules");
    let mut fresh_engine = DnsFilterEngine::new();
    reloaded.apply_to_engine(&mut fresh_engine);

    assert_eq!(
        fresh_engine.allowlist_rules(),
        vec![
            "allowed-site.example".to_string(),
            "media.allowed-other.example".to_string(),
        ]
    );
}
