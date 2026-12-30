use adsinkdns_core::crypto::{
    admin_auth::{decrypt_admin_vault, AdminAuthManager},
    derive_session_key, IdentityKeyPair, SymmetricCipher,
};

#[test]
fn tdd_derive_session_key_does_not_use_hardcoded_0x42_key_and_separates_boundaries() {
    let secret = b"ephemeral-secret-ab";
    let peer_pk = b"peer-public-c";
    let salt = b"salt-v1";

    // Must NOT match the legacy hardcoded blake3::Hasher::new_keyed(&[0x42; 32]) digest
    let mut legacy_hasher = blake3::Hasher::new_keyed(&[0x42; 32]);
    legacy_hasher.update(secret);
    legacy_hasher.update(peer_pk);
    legacy_hasher.update(salt);
    let legacy_hardcoded_digest = *legacy_hasher.finalize().as_bytes();

    let derived = derive_session_key(secret, peer_pk, salt);
    assert_ne!(
        derived, legacy_hardcoded_digest,
        "derive_session_key must not use hardcoded blake3 key [0x42; 32]"
    );

    // Deterministic for identical inputs
    assert_eq!(derived, derive_session_key(secret, peer_pk, salt));

    // Domain-separated against concatenation boundary collisions: ("ab", "c") != ("a", "bc")
    let k1 = derive_session_key(b"ab", b"c", b"salt");
    let k2 = derive_session_key(b"a", b"bc", b"salt");
    assert_ne!(
        k1, k2,
        "derive_session_key must length-prefix inputs to prevent boundary collisions"
    );
}

#[test]
fn tdd_random_nonce_and_vault_roundtrip_remain_unique_and_valid() {
    let n1 = SymmetricCipher::generate_nonce();
    let n2 = SymmetricCipher::generate_nonce();
    assert_ne!(n1, n2, "OS CSPRNG nonces must not collide");

    let id = IdentityKeyPair::generate();
    let mut mgr = AdminAuthManager::new();
    let enc = mgr
        .setup_admin(
            "Admin",
            "admin@example.com",
            "StrongPass!2026",
            &id,
            false,
            1_750_000_000,
        )
        .expect("setup_admin");
    let vault =
        decrypt_admin_vault(&enc, "StrongPass!2026", &enc.device_id).expect("decrypt_admin_vault");
    assert_eq!(vault.device_id, enc.device_id);
}
