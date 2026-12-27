use std::io::Cursor;

use adsinkdns_core::crypto::{
    derive_directional_keys, hash_blake3, EphemeralKeyPair, IdentityKeyPair, SymmetricCipher,
};
use adsinkdns_core::dns::DnsFilterEngine;
use adsinkdns_core::transfer::{ResumableTransferState, TransferManifest};

#[test]
fn p2p_transfer_manifest_detects_single_bit_tamper_and_tracks_resumable_chunks() {
    // 2.25 MiB payload -> 3 chunks (1 MiB, 1 MiB, 256 KiB)
    let mut payload = vec![0xA5u8; 2 * 1024 * 1024 + 256 * 1024];
    let manifest_clean =
        TransferManifest::build_from_reader("backup.tar".to_string(), Cursor::new(&payload))
            .expect("build clean manifest");
    assert_eq!(manifest_clean.chunks.len(), 3);

    // Flip 1 bit in chunk #1 -> chunk hash and Merkle root must change
    payload[1024 * 1024 + 7] ^= 0x01;
    let manifest_tampered =
        TransferManifest::build_from_reader("backup.tar".to_string(), Cursor::new(&payload))
            .expect("build tampered manifest");
    assert_eq!(
        manifest_clean.chunks[0].blake3_hash,
        manifest_tampered.chunks[0].blake3_hash
    );
    assert_ne!(
        manifest_clean.chunks[1].blake3_hash,
        manifest_tampered.chunks[1].blake3_hash
    );
    assert_ne!(manifest_clean.root_hash, manifest_tampered.root_hash);

    // Resumable state tracks missing chunks and ignores out-of-bounds indices safely
    let mut state = ResumableTransferState::new(3);
    assert!(!state.is_complete());
    assert_eq!(state.missing_chunks(), vec![0, 1, 2]);
    state.mark_received(0);
    state.mark_received(2);
    state.mark_received(999); // out-of-bounds must not panic or complete transfer
    assert!(state.is_chunk_received(0));
    assert!(!state.is_chunk_received(1));
    assert!(state.is_chunk_received(2));
    assert!(!state.is_complete());
    assert_eq!(state.missing_chunks(), vec![1]);

    state.mark_received(1);
    assert!(state.is_complete());
    assert!(state.missing_chunks().is_empty());
}

#[test]
fn encrypted_clipboard_and_lan_channel_enforces_identity_auth_and_aead_tamper_rejection() {
    let admin_id = IdentityKeyPair::generate();
    let user_id = IdentityKeyPair::generate();
    let attacker_id = IdentityKeyPair::generate();

    let admin_eph = EphemeralKeyPair::generate();
    let user_eph = EphemeralKeyPair::generate();
    let context = b"adsinkdns-v030-clipboard-and-lan-v1";

    let signed_admin = admin_eph.sign_public(&admin_id, context);
    let signed_user = user_eph.sign_public(&user_id, context);

    // Valid expected identity passes; wrong identity (MITM) or wrong context fails
    signed_admin
        .verify_expected_identity(&admin_id.public_key_bytes(), context)
        .expect("valid admin identity");
    assert!(signed_admin
        .verify_expected_identity(&attacker_id.public_key_bytes(), context)
        .is_err());
    assert!(signed_admin
        .verify_expected_identity(&admin_id.public_key_bytes(), b"wrong-context")
        .is_err());
    signed_user
        .verify_expected_identity(&user_id.public_key_bytes(), context)
        .expect("valid user identity");

    let shared_admin = admin_eph
        .diffie_hellman(&user_eph.public_key_bytes())
        .expect("admin dh");
    let shared_user = user_eph
        .diffie_hellman(&admin_eph.public_key_bytes())
        .expect("user dh");
    assert_eq!(shared_admin, shared_user);

    let admin_keys = derive_directional_keys(
        &shared_admin,
        &admin_eph.public_key_bytes(),
        &user_eph.public_key_bytes(),
        true,
        context,
    );
    let user_keys = derive_directional_keys(
        &shared_user,
        &admin_eph.public_key_bytes(),
        &user_eph.public_key_bytes(),
        false,
        context,
    );
    assert_ne!(
        admin_keys.send_key, admin_keys.recv_key,
        "directional keys must differ to block reflection attacks"
    );
    assert_eq!(admin_keys.send_key, user_keys.recv_key);

    let cipher = SymmetricCipher::new(&admin_keys.send_key);
    let nonce1 = SymmetricCipher::generate_nonce();
    let nonce2 = SymmetricCipher::generate_nonce();
    assert_ne!(nonce1, nonce2);

    let secret_clipboard = b"sensitive-domain.internal";
    let mut ciphertext = cipher
        .encrypt(&nonce1, secret_clipboard)
        .expect("encrypt clipboard");
    assert_ne!(ciphertext.as_slice(), secret_clipboard);

    let decrypted = cipher
        .decrypt(&nonce1, &ciphertext)
        .expect("decrypt valid ciphertext");
    assert_eq!(decrypted, secret_clipboard);

    // Wrong nonce must fail authentication
    assert!(cipher.decrypt(&nonce2, &ciphertext).is_err());

    // Flipping 1 bit in ciphertext must fail AEAD Poly1305 verification
    ciphertext[0] ^= 0x80;
    assert!(cipher.decrypt(&nonce1, &ciphertext).is_err());
}

#[test]
fn custom_filter_url_validation_blocks_insecure_schemes_and_oversized_inputs() {
    let mut engine = DnsFilterEngine::new();
    for bad_url in [
        "",
        "http://example.com/hosts.txt",
        "file:///etc/hosts",
        "ftp://example.com/hosts.txt",
        "javascript:alert(1)",
        &format!("https://example.com/{}", "a".repeat(2100)),
    ] {
        assert!(
            engine.add_custom_url(bad_url).is_err(),
            "insecure or oversized filter URL must be rejected: {bad_url}"
        );
    }

    assert!(engine
        .add_custom_url("https://example.org/valid-list.txt")
        .is_ok());
}

#[test]
fn release_digest_verification_rejects_tampered_binary_bytes() {
    let original_artifact = b"AdSinkDNS-v0.3.0-release-binary-payload";
    let expected_hash = hash_blake3(original_artifact);

    let mut tampered_artifact = original_artifact.to_vec();
    tampered_artifact[10] ^= 0x01;
    let tampered_hash = hash_blake3(&tampered_artifact);

    assert_ne!(
        expected_hash, tampered_hash,
        "1-bit binary modification must fail cryptographic digest verification"
    );
}
