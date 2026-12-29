use adsinkdns_core::crypto::admin_auth::{AdminAuthManager, ElevationCompletionParams};
use adsinkdns_core::crypto::{
    derive_directional_keys_with_identities, IdentityKeyPair, SymmetricCipher,
};
use adsinkdns_core::pairing::qr::QrAirGappedCapsule;

#[test]
fn rc12_locked_admin_cannot_downgrade_or_rejoin_or_resetup() {
    let admin_id = IdentityKeyPair::generate();
    let other_admin_id = IdentityKeyPair::generate();
    let mut mgr = AdminAuthManager::new();
    let _vault = mgr
        .setup_admin(
            "Owner",
            "owner@example.com",
            "StrongPass!2026",
            &admin_id,
            false,
            1_750_000_000,
        )
        .expect("setup_admin should succeed");
    mgr.is_locked = true;

    assert!(
        mgr.set_device_role_direct("user").is_err(),
        "locked Admin must not be allowed to downgrade to user role"
    );
    assert!(
        mgr.join_as_managed_user(&other_admin_id.public_key_hex(), "dev-1")
            .is_err(),
        "locked Admin must not be allowed to overwrite state via join_as_managed_user"
    );
    assert!(
        mgr.setup_admin(
            "Attacker",
            "evil@example.com",
            "AttackerPass!2026",
            &other_admin_id,
            false,
            1_750_000_010,
        )
        .is_err(),
        "locked Admin must not allow setup_admin overwrite"
    );
}

#[test]
fn rc12_managed_user_cannot_rebind_to_different_admin() {
    let admin_a = IdentityKeyPair::generate();
    let admin_b = IdentityKeyPair::generate();
    let mut mgr = AdminAuthManager::new();
    mgr.join_as_managed_user(&admin_a.public_key_hex(), "dev-managed")
        .expect("initial join should succeed");

    assert!(
        mgr.join_as_managed_user(&admin_b.public_key_hex(), "dev-managed")
            .is_err(),
        "already-managed User must not be able to rebind to another Admin"
    );
}

#[test]
fn rc13_2fa_wrong_code_fails_aead_decryption_directly() {
    let approver_id = IdentityKeyPair::generate();
    let requester_id = IdentityKeyPair::generate();
    let mut approver_mgr = AdminAuthManager::new();
    let enc_vault = approver_mgr
        .setup_admin(
            "Owner",
            "owner@example.com",
            "StrongPass!2026",
            &approver_id,
            false,
            1_750_000_000,
        )
        .expect("setup_admin");
    let approver_dev_id = enc_vault.device_id.clone();
    let vault = approver_mgr
        .unlock_with_password(&enc_vault, "StrongPass!2026", &approver_dev_id)
        .expect("unlock");

    let mut req_mgr = AdminAuthManager::new();
    req_mgr.admin_group_pubkeys = vec![approver_id.public_key_hex()];

    let (req, eph_sk) = req_mgr
        .create_elevation_request(&requester_id, "owner@example.com", "NewAdminPass!2026")
        .expect("create request");
    let (approval, valid_code) = approver_mgr
        .approve_elevation_2fa(&approver_id, &req, &vault, 1_750_000_010)
        .expect("approve");

    let wrong_code = if valid_code == "000000" {
        "000001"
    } else {
        "000000"
    };
    let err = req_mgr
        .complete_elevation_2fa(
            &approval,
            ElevationCompletionParams {
                requester_identity: &requester_id,
                requester_ephemeral_sk: &eph_sk,
                email: "owner@example.com",
                password: "NewAdminPass!2026",
                code_2fa: wrong_code,
            },
            1_750_000_020,
        )
        .expect_err("wrong 2FA code must fail");
    let err_str = err.to_string();
    assert!(
        err_str.contains("decryption failed") || err_str.contains("Invalid 2FA"),
        "wrong 2FA code should fail AEAD key derivation/decryption directly, got: {err_str}"
    );
    // Valid code should still succeed on a fresh attempt (before max retries)
    req_mgr
        .complete_elevation_2fa(
            &approval,
            ElevationCompletionParams {
                requester_identity: &requester_id,
                requester_ephemeral_sk: &eph_sk,
                email: "owner@example.com",
                password: "NewAdminPass!2026",
                code_2fa: &valid_code,
            },
            1_750_000_025,
        )
        .expect("valid 2FA code should succeed");
}

#[test]
fn rc19_directional_kdf_binds_identities_and_capsule_binds_aad() {
    let shared = [0x42u8; 32];
    let init_eph = [0x11u8; 32];
    let resp_eph = [0x22u8; 32];
    let init_id_a = [0xAAu8; 32];
    let init_id_b = [0xABu8; 32];
    let resp_id = [0xCCu8; 32];
    let salt = [0x99u8; 32];

    let k1 = derive_directional_keys_with_identities(
        &shared, &init_eph, &resp_eph, &init_id_a, &resp_id, true, &salt,
    );
    let k2 = derive_directional_keys_with_identities(
        &shared, &init_eph, &resp_eph, &init_id_b, &resp_id, true, &salt,
    );
    assert_ne!(
        k1.send_key, k2.send_key,
        "anti-UKS: changing initiator identity public key must change derived session keys"
    );

    // Capsule AEAD AAD binds capsule_type: decrypting ciphertext without matching AAD must fail
    let sender = IdentityKeyPair::generate();
    let key = [0x55u8; 32];
    let cap = QrAirGappedCapsule::pack_encrypted("clipboard", b"secret-data", &key, &sender)
        .expect("pack");
    // Direct decrypt without AAD must fail because AEAD binds (v, capsule_type, sender_pk)
    let cipher = SymmetricCipher::new(&key);
    let mut nonce = [0u8; 12];
    for (i, chunk) in cap
        .nonce_hex
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .enumerate()
    {
        nonce[i] = u8::from_str_radix(std::str::from_utf8(chunk).unwrap(), 16).unwrap();
    }
    let mut ct = Vec::new();
    for chunk in cap.ciphertext_hex.as_bytes().as_chunks::<2>().0 {
        ct.push(u8::from_str_radix(std::str::from_utf8(chunk).unwrap(), 16).unwrap());
    }
    assert!(
        cipher.decrypt(&nonce, &ct).is_err(),
        "QrAirGappedCapsule ciphertext must bind AAD so empty-AAD decrypt fails"
    );
    assert_eq!(
        cap.unpack_and_decrypt(&key).expect("unpack"),
        b"secret-data"
    );
}
