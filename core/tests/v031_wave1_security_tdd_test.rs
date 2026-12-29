use adsinkdns_core::crypto::IdentityKeyPair;
use adsinkdns_core::pairing::{
    QrConfigSyncPayload, CONFIG_FLAG_DARK_THEME, CONFIG_FLAG_SAFE_SEARCH,
};

#[test]
fn rc02_ps1_legacy_format_is_retired_and_rejected() {
    let id = IdentityKeyPair::generate();
    let now = 1_765_000_000u64;
    let payload = QrConfigSyncPayload::create_signed(
        &id,
        "Admin-PC",
        now,
        CONFIG_FLAG_SAFE_SEARCH | CONFIG_FLAG_DARK_THEME,
        vec![1, 2],
        vec![],
        vec![],
        Some("192.168.1.10".to_string()),
        Some(15354),
    )
    .expect("create_signed");

    let ps1 = payload.to_sync_code().expect("to_sync_code");
    assert!(ps1.starts_with("PS1:"));

    let res = QrConfigSyncPayload::from_raw_and_verify(&ps1, now + 5);
    assert!(
        res.is_err(),
        "PS1: format must be retired and rejected by from_raw_and_verify"
    );
}

#[test]
fn rc02_ad2_export_carries_ed25519_pubkey_and_zero_pubkey_rejected() {
    let id = IdentityKeyPair::generate();
    let now = 1_765_000_000u64;
    let mut payload = QrConfigSyncPayload::create_signed(
        &id,
        "Admin-PC",
        now,
        CONFIG_FLAG_SAFE_SEARCH,
        vec![1],
        vec![],
        vec![],
        Some("192.168.1.10".to_string()),
        Some(15354),
    )
    .expect("create_signed");

    let ad2 = payload.to_ad2_sync_code().expect("to_ad2_sync_code");
    let decoded = QrConfigSyncPayload::from_raw_and_verify(&ad2, now + 5).expect("ad2 decode");

    assert_ne!(
        decoded.ed25519_pub, [0u8; 32],
        "Newly exported AD2 sync code must carry a non-zero Ed25519 public key"
    );

    payload.ed25519_pub = [0u8; 32];
    assert!(
        payload.verify_with_time(now + 5).is_err(),
        "verify_with_time must reject a zeroed Ed25519 public key"
    );
}
