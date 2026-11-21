use std::io::Cursor;
use std::time::{SystemTime, UNIX_EPOCH};

use privsuite_core::crypto::{derive_session_key, IdentityKeyPair, SymmetricCipher};
use privsuite_core::dns::{DnsFilterEngine, DnsVerdict, SafeSearchEngine};
use privsuite_core::firewall::{AppState, BlockReason, FirewallPolicyEngine, PolicyVerdict};
use privsuite_core::net::{LanRouteFilter, RouteAction};
use privsuite_core::pairing::{compute_sas_code, QrPairingPayload};
use privsuite_core::transfer::{ResumableTransferState, TransferManifest, CHUNK_SIZE};

#[test]
fn test_end_to_end_zero_bug_pairing_and_transfer_pipeline() {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock")
        .as_secs();

    // 1. Peer Identities
    let peer_a_identity = IdentityKeyPair::generate();
    let peer_b_identity = IdentityKeyPair::generate();

    // 2. Peer A creates QR payload (Windows displaying QR)
    let qr_payload = QrPairingPayload::create(
        "win_desktop".into(),
        "Studio PC".into(),
        "192.168.1.100".into(),
        42424,
        &peer_a_identity,
        None,
    )
    .expect("QR generation must succeed");

    let qr_json = qr_payload.to_json().expect("QR serialization must succeed");

    // 3. Peer B scans QR code (Android camera decoding)
    let scanned_payload = QrPairingPayload::parse_and_verify(&qr_json, now)
        .expect("QR verification must pass for valid payload");
    assert_eq!(scanned_payload.dev_id, "win_desktop");
    assert_eq!(scanned_payload.ip, "192.168.1.100");

    // 4. Mutual SAS Verification (6-digit validation code)
    let session_nonce = b"mutual_ephemeral_nonce_987654";
    let sas_a = compute_sas_code(
        &peer_a_identity.public_key_bytes(),
        &peer_b_identity.public_key_bytes(),
        session_nonce,
    );
    let sas_b = compute_sas_code(
        &peer_b_identity.public_key_bytes(),
        &peer_a_identity.public_key_bytes(),
        session_nonce,
    );
    assert_eq!(
        sas_a, sas_b,
        "SAS codes must be 100% identical on both screens"
    );

    // 5. Encrypted Session
    let session_key = derive_session_key(
        &peer_a_identity.public_key_bytes(),
        &peer_b_identity.public_key_bytes(),
        session_nonce,
    );
    let cipher_a = SymmetricCipher::new(&session_key);
    let cipher_b = SymmetricCipher::new(&session_key);

    let test_msg = b"Zero-cloud local encrypted packet";
    let nonce = SymmetricCipher::generate_nonce();
    let encrypted = cipher_a
        .encrypt(&nonce, test_msg)
        .expect("encryption succeeds");
    let decrypted = cipher_b
        .decrypt(&nonce, &encrypted)
        .expect("decryption succeeds");
    assert_eq!(&decrypted[..], test_msg);

    // 6. Network Bypass Evaluation (RFC 1918 must bypass VPN black-hole)
    let peer_ip: std::net::IpAddr = "192.168.1.100".parse().expect("valid IP");
    assert_eq!(
        LanRouteFilter::evaluate_destination(&peer_ip),
        RouteAction::DirectBypass,
        "Local P2P transfer destination must be routed directly"
    );

    // 7. Transfer Streaming & Resumability
    let file_content = vec![0x33u8; (CHUNK_SIZE * 3) + 128]; // 3 full chunks + 1 partial
    let manifest =
        TransferManifest::build_from_reader("large_backup.tar".into(), Cursor::new(&file_content))
            .expect("manifest generation succeeds");
    assert_eq!(manifest.chunk_count, 4);

    let mut transfer_tracker = ResumableTransferState::new(manifest.chunk_count);
    transfer_tracker.mark_received(0);
    transfer_tracker.mark_received(1);
    // Simulating packet drop on chunk 2
    transfer_tracker.mark_received(3);

    assert_eq!(transfer_tracker.missing_chunks(), vec![2]);
    assert!(!transfer_tracker.is_complete());

    // Resume transfer of missing chunk
    transfer_tracker.mark_received(2);
    assert!(transfer_tracker.is_complete());

    // 8. DNS Filter Engine & SafeSearch
    let mut dns_filter = DnsFilterEngine::new();
    dns_filter.add_block_rule("telemetry.vendor.com");
    dns_filter.add_allow_rule("trusted.telemetry.vendor.com");

    assert!(matches!(
        dns_filter.evaluate("telemetry.vendor.com"),
        DnsVerdict::Block(_)
    ));
    assert!(matches!(
        dns_filter.evaluate("sub.telemetry.vendor.com"),
        DnsVerdict::Block(_)
    ));
    assert_eq!(
        dns_filter.evaluate("trusted.telemetry.vendor.com"),
        DnsVerdict::Allow
    );

    let ss_rewrite = SafeSearchEngine::rewrite_domain("google.fr");
    assert!(ss_rewrite.is_some());
    assert_eq!(ss_rewrite.expect("rewrite").0, "forcesafesearch.google.com");

    // 9. Contextual Firewall Policy
    let mut fw = FirewallPolicyEngine::new();
    fw.set_screen_state(false); // Screen turned off
    assert_eq!(
        fw.evaluate("com.background.tracker", AppState::Background, now, true),
        PolicyVerdict::Block(BlockReason::ScreenOffCutoff)
    );

    // 10. 100% Air-Gapped Zero-Network Data Capsule (Zero radio, direct in QR)
    let air_gapped_secret = b"Ultra-secure airgapped token transferred without any WiFi or radio";
    let capsule = privsuite_core::pairing::QrAirGappedCapsule::pack_encrypted(
        "secret_note",
        air_gapped_secret,
        &session_key,
        &peer_a_identity,
    )
    .expect("capsule pack succeeds");

    let restored_secret = capsule
        .unpack_and_decrypt(&session_key)
        .expect("airgapped decryption succeeds");
    assert_eq!(&restored_secret[..], air_gapped_secret);
}
