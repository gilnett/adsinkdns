use crate::crypto::IdentityKeyPair;
use crate::error::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminRoleLinkMode {
    Standalone,
    Managed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminVault {
    pub pseudo: String,
    pub email: String,
    pub admin_root_secret: [u8; 32],
    pub admin_pubkey_hex: String,
    pub device_id: String,
    pub remember_unlock: bool,
    pub created_at_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedAdminVault {
    pub salt: [u8; 16],
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
    pub device_id: String,
}

impl EncryptedAdminVault {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(16 + 12 + self.ciphertext.len() + self.device_id.len());
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.ciphertext);
        out.extend_from_slice(self.device_id.as_bytes());
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminSessionToken {
    pub device_id: String,
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminElevationRequest {
    pub requester_device_id: String,
    pub requester_pubkey: [u8; 32],
    pub requester_ephemeral_pk: [u8; 32],
    pub email: String,
    pub password_commitment: [u8; 32],
    pub nonce: [u8; 16],
    pub signature: [u8; 64],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminElevationApproval2FA {
    pub approver_device_id: String,
    pub approver_pubkey: [u8; 32],
    pub target_device_id: String,
    pub code_2fa: String,
    pub expires_at_unix: u64,
    pub nonce: [u8; 16],
    pub ephemeral_nonce: [u8; 12],
    pub encrypted_bundle: Vec<u8>,
    pub signature: [u8; 64],
}

#[derive(Debug, Clone, Copy)]
pub struct ElevationCompletionParams<'a> {
    pub requester_identity: &'a IdentityKeyPair,
    pub requester_ephemeral_sk: &'a [u8; 32],
    pub email: &'a str,
    pub password: &'a str,
    pub code_2fa: &'a str,
}

#[derive(Debug, Clone)]
pub struct AdminAuthManager {
    pub link_mode: AdminRoleLinkMode,
    pub is_admin: bool,
    pub is_locked: bool,
    pub failed_attempts: u32,
    pub admin_group_pubkeys: Vec<String>,
    pub registered_device_ids: Vec<String>,
    pub consumed_2fa_nonces: Vec<[u8; 16]>,
}

impl Default for AdminAuthManager {
    fn default() -> Self {
        Self::new()
    }
}

impl AdminAuthManager {
    pub fn new() -> Self {
        Self {
            link_mode: AdminRoleLinkMode::Standalone,
            is_admin: false,
            is_locked: false,
            failed_attempts: 0,
            admin_group_pubkeys: Vec::new(),
            registered_device_ids: Vec::new(),
            consumed_2fa_nonces: Vec::new(),
        }
    }

    pub fn setup_admin(
        &mut self,
        _pseudo: &str,
        _email: &str,
        _password: &str,
        _identity: &IdentityKeyPair,
        _remember_unlock: bool,
        _now_unix: u64,
    ) -> Result<EncryptedAdminVault> {
        Err(Error::Crypto("admin_auth not implemented".to_string()))
    }

    pub fn join_as_managed_user(
        &mut self,
        _admin_pubkey_hex: &str,
        _own_device_id: &str,
    ) -> Result<()> {
        Err(Error::Crypto("admin_auth not implemented".to_string()))
    }

    pub fn set_device_role_direct(&mut self, _role: &str) -> Result<()> {
        Err(Error::Crypto("admin_auth not implemented".to_string()))
    }

    pub fn unlock_with_password(
        &mut self,
        _vault: &EncryptedAdminVault,
        _password: &str,
        _own_device_id: &str,
    ) -> Result<AdminVault> {
        Err(Error::Crypto("admin_auth not implemented".to_string()))
    }

    pub fn seal_session_token(
        &self,
        _vault: &AdminVault,
        _identity: &IdentityKeyPair,
    ) -> Result<AdminSessionToken> {
        Err(Error::Crypto("admin_auth not implemented".to_string()))
    }

    pub fn unseal_session_token(
        &mut self,
        _token: &AdminSessionToken,
        _identity: &IdentityKeyPair,
        _expected_device_id: &str,
    ) -> Result<String> {
        Err(Error::Crypto("admin_auth not implemented".to_string()))
    }

    pub fn register_device_id(
        &mut self,
        _device_id: &str,
        _pubkey: &[u8; 32],
    ) -> Result<()> {
        Err(Error::Crypto("admin_auth not implemented".to_string()))
    }

    pub fn create_elevation_request(
        &self,
        _identity: &IdentityKeyPair,
        _email: &str,
        _password: &str,
    ) -> Result<(AdminElevationRequest, [u8; 32])> {
        Err(Error::Crypto("admin_auth not implemented".to_string()))
    }

    pub fn approve_elevation_2fa(
        &self,
        _approver_identity: &IdentityKeyPair,
        _request: &AdminElevationRequest,
        _vault: &AdminVault,
        _now_unix: u64,
    ) -> Result<(AdminElevationApproval2FA, String)> {
        Err(Error::Crypto("admin_auth not implemented".to_string()))
    }

    pub fn complete_elevation_2fa(
        &mut self,
        _approval: &AdminElevationApproval2FA,
        _params: ElevationCompletionParams<'_>,
        _now_unix: u64,
    ) -> Result<EncryptedAdminVault> {
        Err(Error::Crypto("admin_auth not implemented".to_string()))
    }
}

pub fn derive_strict_device_id(_pubkey: &[u8; 32]) -> String {
    String::new()
}

pub fn verify_device_id_matches_pubkey(_device_id: &str, _pubkey: &[u8; 32]) -> bool {
    false
}

pub fn encrypt_admin_vault(_vault: &AdminVault, _password: &str) -> Result<EncryptedAdminVault> {
    Err(Error::Crypto("admin_auth not implemented".to_string()))
}

pub fn decrypt_admin_vault(
    _encrypted: &EncryptedAdminVault,
    _password: &str,
    _expected_device_id: &str,
) -> Result<AdminVault> {
    Err(Error::Crypto("admin_auth not implemented".to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
        !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
    }

    fn sample_vault(identity: &IdentityKeyPair) -> AdminVault {
        AdminVault {
            pseudo: "gilnet-admin".to_string(),
            email: "admin@adsinkdns.local".to_string(),
            admin_root_secret: [0xA5; 32],
            admin_pubkey_hex: identity.public_key_hex(),
            device_id: derive_strict_device_id(&identity.public_key_bytes()),
            remember_unlock: false,
            created_at_unix: 1_796_417_563,
        }
    }

    #[test]
    fn test_admin_vault_argon2id_chacha20_roundtrip_and_zero_plaintext_leak() {
        let id = IdentityKeyPair::generate();
        let vault = sample_vault(&id);
        let password = "Strong!Password2026";

        let encrypted = encrypt_admin_vault(&vault, password).expect("encrypt vault");
        let raw = encrypted.to_bytes();

        assert!(!contains_subslice(&raw, password.as_bytes()));
        assert!(!contains_subslice(&raw, vault.email.as_bytes()));
        assert!(!contains_subslice(&raw, &vault.admin_root_secret));

        let decrypted =
            decrypt_admin_vault(&encrypted, password, &vault.device_id).expect("decrypt vault");
        assert_eq!(decrypted, vault);
    }

    #[test]
    fn test_admin_vault_ind_cpa_random_salt_and_nonce() {
        let id = IdentityKeyPair::generate();
        let vault = sample_vault(&id);
        let password = "Strong!Password2026";

        let enc1 = encrypt_admin_vault(&vault, password).expect("encrypt 1");
        let enc2 = encrypt_admin_vault(&vault, password).expect("encrypt 2");

        assert_ne!(enc1.salt, enc2.salt);
        assert_ne!(enc1.nonce, enc2.nonce);
        assert_ne!(enc1.ciphertext, enc2.ciphertext);
    }

    #[test]
    fn test_admin_vault_aead_bitflip_tampering_rejected() {
        let id = IdentityKeyPair::generate();
        let vault = sample_vault(&id);
        let password = "Strong!Password2026";
        let encrypted = encrypt_admin_vault(&vault, password).expect("encrypt vault");

        let mut bad_ct = encrypted.clone();
        bad_ct.ciphertext[0] ^= 0x01;
        assert!(decrypt_admin_vault(&bad_ct, password, &vault.device_id).is_err());

        let mut bad_nonce = encrypted.clone();
        bad_nonce.nonce[0] ^= 0x01;
        assert!(decrypt_admin_vault(&bad_nonce, password, &vault.device_id).is_err());

        let mut bad_salt = encrypted.clone();
        bad_salt.salt[0] ^= 0x01;
        assert!(decrypt_admin_vault(&bad_salt, password, &vault.device_id).is_err());

        let last = encrypted.ciphertext.len() - 1;
        let mut bad_tag = encrypted.clone();
        bad_tag.ciphertext[last] ^= 0x01;
        assert!(decrypt_admin_vault(&bad_tag, password, &vault.device_id).is_err());

        // AAD device_id mismatch must reject decryption
        assert!(decrypt_admin_vault(&encrypted, password, "wrong-device-id").is_err());
    }

    #[test]
    fn test_admin_vault_wrong_password_and_invalid_inputs_rejected() {
        let id = IdentityKeyPair::generate();
        let vault = sample_vault(&id);
        let encrypted = encrypt_admin_vault(&vault, "CorrectPass#123").expect("encrypt");
        assert!(decrypt_admin_vault(&encrypted, "CorrectPass#124", &vault.device_id).is_err());

        let mut mgr = AdminAuthManager::new();
        assert!(mgr.setup_admin("", "a@b.fr", "StrongPass#1", &id, false, 100).is_err());
        assert!(mgr.setup_admin("admin", "not-an-email", "StrongPass#1", &id, false, 100).is_err());
        assert!(mgr.setup_admin("admin", "a@b.fr", "short", &id, false, 100).is_err());
    }

    #[test]
    fn test_admin_startup_lock_bruteforce_and_sealed_session_token() {
        let id_a = IdentityKeyPair::generate();
        let id_b = IdentityKeyPair::generate();
        let dev_a = derive_strict_device_id(&id_a.public_key_bytes());
        let dev_b = derive_strict_device_id(&id_b.public_key_bytes());

        let mut mgr = AdminAuthManager::new();
        let enc = mgr
            .setup_admin("admin", "admin@site.fr", "StrongPass#1", &id_a, false, 100)
            .expect("setup admin");

        // Simulating restart: locked by default when remember_unlock == false
        mgr.is_locked = true;
        assert!(mgr.unlock_with_password(&enc, "WrongPass#1", &dev_a).is_err());
        assert!(mgr.unlock_with_password(&enc, "WrongPass#2", &dev_a).is_err());
        assert!(mgr.unlock_with_password(&enc, "WrongPass#3", &dev_a).is_err());
        assert!(mgr.failed_attempts >= 3);
        // Even correct password is temporarily locked out after 3 failures
        assert!(mgr.unlock_with_password(&enc, "StrongPass#1", &dev_a).is_err());

        // Sealed session token bound to device_id + identity.key
        let mut mgr_remember = AdminAuthManager::new();
        let enc2 = mgr_remember
            .setup_admin("admin", "admin@site.fr", "StrongPass#1", &id_a, true, 100)
            .expect("setup admin remember");
        let vault2 = decrypt_admin_vault(&enc2, "StrongPass#1", &dev_a).expect("decrypt");
        let token = mgr_remember
            .seal_session_token(&vault2, &id_a)
            .expect("seal session");

        assert!(mgr_remember.unseal_session_token(&token, &id_a, &dev_a).is_ok());
        // Copying session token to another device/identity must fail
        assert!(mgr_remember.unseal_session_token(&token, &id_b, &dev_b).is_err());
    }

    #[test]
    fn test_strict_device_id_uniqueness_binding_and_duplicate_rejection() {
        let id_a = IdentityKeyPair::generate();
        let id_b = IdentityKeyPair::generate();
        let dev_a = derive_strict_device_id(&id_a.public_key_bytes());
        let dev_b = derive_strict_device_id(&id_b.public_key_bytes());

        assert!(!dev_a.is_empty());
        assert_ne!(dev_a, dev_b);
        assert!(verify_device_id_matches_pubkey(&dev_a, &id_a.public_key_bytes()));
        assert!(!verify_device_id_matches_pubkey(&dev_a, &id_b.public_key_bytes()));

        let mut mgr = AdminAuthManager::new();
        mgr.register_device_id(&dev_a, &id_a.public_key_bytes())
            .expect("register dev_a");
        // Duplicate device ID or mismatched pubkey must fail
        assert!(mgr.register_device_id(&dev_a, &id_a.public_key_bytes()).is_err());
        assert!(mgr.register_device_id(&dev_b, &id_a.public_key_bytes()).is_err());
    }

    #[test]
    fn test_standalone_user_vs_managed_user_elevation_limits() {
        let admin_id = IdentityKeyPair::generate();
        let user_id = IdentityKeyPair::generate();
        let user_dev = derive_strict_device_id(&user_id.public_key_bytes());

        // Standalone user can create their own Admin space, but cannot self-promote directly
        let mut standalone = AdminAuthManager::new();
        assert!(standalone.set_device_role_direct("admin").is_err());
        assert!(standalone
            .setup_admin("solo-admin", "solo@site.fr", "StrongPass#1", &user_id, false, 100)
            .is_ok());

        // Managed user bound to an Admin cannot self-promote or create a rogue Admin
        let mut managed = AdminAuthManager::new();
        managed
            .join_as_managed_user(&admin_id.public_key_hex(), &user_dev)
            .expect("join managed");
        assert_eq!(managed.link_mode, AdminRoleLinkMode::Managed);
        assert!(managed.set_device_role_direct("admin").is_err());
        assert!(managed
            .setup_admin("rogue", "rogue@site.fr", "StrongPass#1", &user_id, false, 100)
            .is_err());
    }

    #[test]
    fn test_admin_2fa_encrypted_elevation_happy_path_and_multi_admin() {
        let admin_id = IdentityKeyPair::generate();
        let requester_id = IdentityKeyPair::generate();
        let admin_dev = derive_strict_device_id(&admin_id.public_key_bytes());
        let req_dev = derive_strict_device_id(&requester_id.public_key_bytes());

        let mut admin_mgr = AdminAuthManager::new();
        let enc_vault = admin_mgr
            .setup_admin("main-admin", "owner@site.fr", "MasterPass#2026", &admin_id, false, 1000)
            .expect("setup main admin");
        let admin_vault =
            decrypt_admin_vault(&enc_vault, "MasterPass#2026", &admin_dev).expect("decrypt");

        let mut req_mgr = AdminAuthManager::new();
        req_mgr
            .join_as_managed_user(&admin_id.public_key_hex(), &req_dev)
            .expect("join managed");

        let (request, req_eph_sk) = req_mgr
            .create_elevation_request(&requester_id, "owner@site.fr", "MasterPass#2026")
            .expect("create elevation request");

        let (approval, code_2fa) = admin_mgr
            .approve_elevation_2fa(&admin_id, &request, &admin_vault, 1010)
            .expect("approve 2fa");
        assert_eq!(code_2fa.len(), 6);

        let new_vault = req_mgr
            .complete_elevation_2fa(
                &approval,
                ElevationCompletionParams {
                    requester_identity: &requester_id,
                    requester_ephemeral_sk: &req_eph_sk,
                    email: "owner@site.fr",
                    password: "MasterPass#2026",
                    code_2fa: &code_2fa,
                },
                1050,
            )
            .expect("complete 2fa");

        assert!(req_mgr.is_admin);
        assert!(decrypt_admin_vault(&new_vault, "MasterPass#2026", &req_dev).is_ok());
    }

    #[test]
    fn test_admin_2fa_rejects_wrong_code_expired_replay_forged_sig_and_third_party_key() {
        let admin_id = IdentityKeyPair::generate();
        let requester_id = IdentityKeyPair::generate();
        let attacker_id = IdentityKeyPair::generate();
        let admin_dev = derive_strict_device_id(&admin_id.public_key_bytes());
        let req_dev = derive_strict_device_id(&requester_id.public_key_bytes());

        let mut admin_mgr = AdminAuthManager::new();
        let enc_vault = admin_mgr
            .setup_admin("main-admin", "owner@site.fr", "MasterPass#2026", &admin_id, false, 1000)
            .expect("setup");
        let admin_vault =
            decrypt_admin_vault(&enc_vault, "MasterPass#2026", &admin_dev).expect("decrypt");

        let mut req_mgr = AdminAuthManager::new();
        req_mgr
            .join_as_managed_user(&admin_id.public_key_hex(), &req_dev)
            .expect("join");
        let (request, req_eph_sk) = req_mgr
            .create_elevation_request(&requester_id, "owner@site.fr", "MasterPass#2026")
            .expect("request");

        let (approval, code_2fa) = admin_mgr
            .approve_elevation_2fa(&admin_id, &request, &admin_vault, 1010)
            .expect("approve");

        // Wrong 2FA code
        assert!(req_mgr
            .complete_elevation_2fa(
                &approval,
                ElevationCompletionParams {
                    requester_identity: &requester_id,
                    requester_ephemeral_sk: &req_eph_sk,
                    email: "owner@site.fr",
                    password: "MasterPass#2026",
                    code_2fa: "000000",
                },
                1020,
            )
            .is_err());

        // Expired 2FA (> 180s)
        assert!(req_mgr
            .complete_elevation_2fa(
                &approval,
                ElevationCompletionParams {
                    requester_identity: &requester_id,
                    requester_ephemeral_sk: &req_eph_sk,
                    email: "owner@site.fr",
                    password: "MasterPass#2026",
                    code_2fa: &code_2fa,
                },
                1200,
            )
            .is_err());

        // Forged Ed25519 signature
        let mut forged = approval.clone();
        forged.signature[0] ^= 0xFF;
        assert!(req_mgr
            .complete_elevation_2fa(
                &forged,
                ElevationCompletionParams {
                    requester_identity: &requester_id,
                    requester_ephemeral_sk: &req_eph_sk,
                    email: "owner@site.fr",
                    password: "MasterPass#2026",
                    code_2fa: &code_2fa,
                },
                1020,
            )
            .is_err());

        // Third-party ephemeral secret key cannot decrypt
        let wrong_eph_sk = [0x42u8; 32];
        assert!(req_mgr
            .complete_elevation_2fa(
                &approval,
                ElevationCompletionParams {
                    requester_identity: &requester_id,
                    requester_ephemeral_sk: &wrong_eph_sk,
                    email: "owner@site.fr",
                    password: "MasterPass#2026",
                    code_2fa: &code_2fa,
                },
                1020,
            )
            .is_err());

        // Locked admin or non-admin user cannot approve
        admin_mgr.is_locked = true;
        assert!(admin_mgr
            .approve_elevation_2fa(&admin_id, &request, &admin_vault, 1010)
            .is_err());
        let user_only_mgr = AdminAuthManager::new();
        assert!(user_only_mgr
            .approve_elevation_2fa(&attacker_id, &request, &admin_vault, 1010)
            .is_err());

        // Valid completion succeeds once, then replay is rejected
        assert!(req_mgr
            .complete_elevation_2fa(
                &approval,
                ElevationCompletionParams {
                    requester_identity: &requester_id,
                    requester_ephemeral_sk: &req_eph_sk,
                    email: "owner@site.fr",
                    password: "MasterPass#2026",
                    code_2fa: &code_2fa,
                },
                1020,
            )
            .is_ok());
        assert!(req_mgr
            .complete_elevation_2fa(
                &approval,
                ElevationCompletionParams {
                    requester_identity: &requester_id,
                    requester_ephemeral_sk: &req_eph_sk,
                    email: "owner@site.fr",
                    password: "MasterPass#2026",
                    code_2fa: &code_2fa,
                },
                1025,
            )
            .is_err());
    }
}
