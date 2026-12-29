use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::Zeroize;

use crate::crypto::{constant_time_eq, encode_hex, IdentityKeyPair};
use crate::error::{Error, Result};

const ADMIN_VAULT_AAD_PREFIX: &[u8] = b"adsinkdns-admin-vault-v1:";
const ADMIN_SESSION_AAD_PREFIX: &[u8] = b"adsinkdns-admin-session-v1:";
const ADMIN_2FA_AAD_PREFIX: &[u8] = b"adsinkdns-admin-2fa-v1:";
const DEVICE_ID_DOMAIN: &[u8] = b"adsinkdns-device-id-v1";
const ADMIN_2FA_TTL_SECS: u64 = 180;
const MAX_UNLOCK_FAILURES: u32 = 3;
const MIN_ADMIN_PASSWORD_LEN: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AdminRoleLinkMode {
    Standalone,
    Managed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminVault {
    pub pseudo: String,
    pub email: String,
    pub admin_root_secret: [u8; 32],
    pub admin_pubkey_hex: String,
    pub device_id: String,
    pub remember_unlock: bool,
    pub created_at_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminSessionToken {
    pub device_id: String,
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminElevationRequest {
    pub requester_device_id: String,
    pub requester_pubkey: [u8; 32],
    pub requester_ephemeral_pk: [u8; 32],
    pub email: String,
    pub password_commitment: [u8; 32],
    pub nonce: [u8; 16],
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminElevationApproval2FA {
    pub approver_device_id: String,
    pub approver_pubkey: [u8; 32],
    pub target_device_id: String,
    pub code_2fa: String,
    pub expires_at_unix: u64,
    pub nonce: [u8; 16],
    pub ephemeral_nonce: [u8; 12],
    pub encrypted_bundle: Vec<u8>,
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ApprovalBundlePlaintext {
    admin_root_secret: [u8; 32],
    admin_group_pubkeys: Vec<String>,
    email_hash: [u8; 32],
    password_commitment: [u8; 32],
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
        pseudo: &str,
        email: &str,
        password: &str,
        identity: &IdentityKeyPair,
        remember_unlock: bool,
        now_unix: u64,
    ) -> Result<EncryptedAdminVault> {
        if self.is_locked {
            return Err(Error::Crypto(
                "Admin account is locked; unlock before modifying Admin setup".to_string(),
            ));
        }
        if self.link_mode == AdminRoleLinkMode::Managed && !self.is_admin {
            return Err(Error::Crypto(
                "Managed user cannot create a standalone Admin without 2FA approval".to_string(),
            ));
        }

        let clean_pseudo = pseudo.trim();
        if clean_pseudo.is_empty() || clean_pseudo.len() > 64 {
            return Err(Error::MalformedPayload(
                "Admin pseudo must be between 1 and 64 characters".to_string(),
            ));
        }
        let clean_email = normalize_and_validate_email(email)?;
        validate_admin_password(password)?;

        let mut root_secret = [0u8; 32];
        OsRng.fill_bytes(&mut root_secret);
        let pubkey_bytes = identity.public_key_bytes();
        let device_id = derive_strict_device_id(&pubkey_bytes);
        let pubkey_hex = identity.public_key_hex();

        let vault = AdminVault {
            pseudo: clean_pseudo.to_string(),
            email: clean_email,
            admin_root_secret: root_secret,
            admin_pubkey_hex: pubkey_hex.clone(),
            device_id: device_id.clone(),
            remember_unlock,
            created_at_unix: now_unix,
        };
        root_secret.zeroize();

        let encrypted = encrypt_admin_vault(&vault, password)?;
        self.is_admin = true;
        self.is_locked = false;
        self.failed_attempts = 0;
        if !self.admin_group_pubkeys.contains(&pubkey_hex) {
            self.admin_group_pubkeys.push(pubkey_hex);
        }
        if !self.registered_device_ids.contains(&device_id) {
            self.registered_device_ids.push(device_id);
        }
        Ok(encrypted)
    }

    pub fn join_as_managed_user(
        &mut self,
        admin_pubkey_hex: &str,
        own_device_id: &str,
    ) -> Result<()> {
        if self.is_locked {
            return Err(Error::Crypto(
                "Device is locked; unlock Admin before changing link mode".to_string(),
            ));
        }
        if self.is_admin {
            return Err(Error::Crypto(
                "Active Admin device cannot join as a managed User".to_string(),
            ));
        }
        if self.link_mode == AdminRoleLinkMode::Managed {
            return Err(Error::Crypto(
                "Device is already a managed User; Admin approval or authorized reset is required"
                    .to_string(),
            ));
        }
        let trimmed_pk = admin_pubkey_hex.trim().to_ascii_lowercase();
        if trimmed_pk.len() != 64 || !trimmed_pk.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::MalformedPayload(
                "Invalid admin public key hex".to_string(),
            ));
        }
        if own_device_id.trim().is_empty() {
            return Err(Error::MalformedPayload(
                "Device ID cannot be empty".to_string(),
            ));
        }
        self.link_mode = AdminRoleLinkMode::Managed;
        self.is_admin = false;
        self.is_locked = false;
        if !self.admin_group_pubkeys.contains(&trimmed_pk) {
            self.admin_group_pubkeys.push(trimmed_pk);
        }
        if !self
            .registered_device_ids
            .contains(&own_device_id.to_string())
        {
            self.registered_device_ids.push(own_device_id.to_string());
        }
        Ok(())
    }

    pub fn set_device_role_direct(&mut self, role: &str) -> Result<()> {
        if self.is_locked {
            return Err(Error::Crypto(
                "Admin account is locked; unlock before changing device role".to_string(),
            ));
        }
        let normalized = role.trim().to_ascii_lowercase();
        if normalized == "user" {
            self.is_admin = false;
            self.is_locked = false;
            return Ok(());
        }
        Err(Error::Crypto(
            "Direct elevation to Admin is forbidden; use Admin setup or encrypted 2FA".to_string(),
        ))
    }

    pub fn unlock_with_password(
        &mut self,
        vault: &EncryptedAdminVault,
        password: &str,
        own_device_id: &str,
    ) -> Result<AdminVault> {
        if self.failed_attempts >= MAX_UNLOCK_FAILURES {
            return Err(Error::Crypto(
                "Admin unlock temporarily locked after repeated failures".to_string(),
            ));
        }
        match decrypt_admin_vault(vault, password, own_device_id) {
            Ok(decrypted) => {
                self.failed_attempts = 0;
                self.is_locked = false;
                Ok(decrypted)
            }
            Err(err) => {
                self.failed_attempts = self.failed_attempts.saturating_add(1);
                Err(err)
            }
        }
    }

    pub fn seal_session_token(
        &self,
        vault: &AdminVault,
        identity: &IdentityKeyPair,
    ) -> Result<AdminSessionToken> {
        if !vault.remember_unlock {
            return Err(Error::Crypto(
                "Session token cannot be sealed when remember_unlock is disabled".to_string(),
            ));
        }
        let own_device_id = derive_strict_device_id(&identity.public_key_bytes());
        if own_device_id != vault.device_id {
            return Err(Error::Crypto(
                "Device ID mismatch for session sealing".to_string(),
            ));
        }

        let mut sealing_key = derive_session_sealing_key(identity, &own_device_id);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&sealing_key));
        sealing_key.zeroize();

        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut nonce);

        let aad = build_aad(ADMIN_SESSION_AAD_PREFIX, &own_device_id);
        let plaintext = vault.admin_pubkey_hex.as_bytes();
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|e| Error::Crypto(format!("Session seal failed: {e}")))?;

        Ok(AdminSessionToken {
            device_id: own_device_id,
            nonce,
            ciphertext,
        })
    }

    pub fn unseal_session_token(
        &mut self,
        token: &AdminSessionToken,
        identity: &IdentityKeyPair,
        expected_device_id: &str,
    ) -> Result<String> {
        let own_device_id = derive_strict_device_id(&identity.public_key_bytes());
        if own_device_id != expected_device_id || token.device_id != expected_device_id {
            return Err(Error::Crypto(
                "Session token does not belong to this device ID".to_string(),
            ));
        }

        let mut sealing_key = derive_session_sealing_key(identity, expected_device_id);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&sealing_key));
        sealing_key.zeroize();

        let aad = build_aad(ADMIN_SESSION_AAD_PREFIX, expected_device_id);
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(&token.nonce),
                Payload {
                    msg: &token.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| Error::Crypto("Session token decryption failed".to_string()))?;

        let pubkey_hex = String::from_utf8(plaintext)
            .map_err(|_| Error::Crypto("Invalid session token payload".to_string()))?;
        self.is_admin = true;
        self.is_locked = false;
        self.failed_attempts = 0;
        Ok(pubkey_hex)
    }

    pub fn register_device_id(&mut self, device_id: &str, pubkey: &[u8; 32]) -> Result<()> {
        if !verify_device_id_matches_pubkey(device_id, pubkey) {
            return Err(Error::Crypto(
                "Device ID does not match Ed25519 public key".to_string(),
            ));
        }
        if self.registered_device_ids.iter().any(|id| id == device_id) {
            return Err(Error::Crypto(
                "Duplicate device ID registration rejected".to_string(),
            ));
        }
        self.registered_device_ids.push(device_id.to_string());
        Ok(())
    }

    pub fn create_elevation_request(
        &self,
        identity: &IdentityKeyPair,
        email: &str,
        password: &str,
    ) -> Result<(AdminElevationRequest, [u8; 32])> {
        let clean_email = normalize_and_validate_email(email)?;
        validate_admin_password(password)?;

        let requester_pubkey = identity.public_key_bytes();
        let requester_device_id = derive_strict_device_id(&requester_pubkey);

        let mut eph_sk_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut eph_sk_bytes);
        let eph_secret = StaticSecret::from(eph_sk_bytes);
        let eph_public = X25519PublicKey::from(&eph_secret);
        let requester_ephemeral_pk = eph_public.to_bytes();

        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);

        let password_commitment = compute_password_commitment(&clean_email, password, &nonce)?;
        let mut req = AdminElevationRequest {
            requester_device_id,
            requester_pubkey,
            requester_ephemeral_pk,
            email: clean_email,
            password_commitment,
            nonce,
            signature: Vec::new(),
        };
        let msg = elevation_request_signing_bytes(&req);
        req.signature = identity.sign(&msg).to_vec();
        Ok((req, eph_sk_bytes))
    }

    pub fn approve_elevation_2fa(
        &self,
        approver_identity: &IdentityKeyPair,
        request: &AdminElevationRequest,
        vault: &AdminVault,
        now_unix: u64,
    ) -> Result<(AdminElevationApproval2FA, String)> {
        if !self.is_admin || self.is_locked {
            return Err(Error::Crypto(
                "Only an unlocked Admin can approve a 2FA elevation request".to_string(),
            ));
        }
        if !verify_device_id_matches_pubkey(&request.requester_device_id, &request.requester_pubkey)
        {
            return Err(Error::Crypto(
                "Requester device ID does not match Ed25519 public key".to_string(),
            ));
        }
        let req_sig: [u8; 64] = request
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| Error::Crypto("Malformed request signature".to_string()))?;
        let req_msg = elevation_request_signing_bytes(request);
        IdentityKeyPair::verify(&request.requester_pubkey, &req_msg, &req_sig)?;

        let clean_email = normalize_and_validate_email(&request.email)?;
        if !constant_time_eq(clean_email.as_bytes(), vault.email.as_bytes()) {
            return Err(Error::Crypto(
                "Admin email mismatch in 2FA request".to_string(),
            ));
        }

        let mut rand_bytes = [0u8; 4];
        OsRng.fill_bytes(&mut rand_bytes);
        let code_num = u32::from_le_bytes(rand_bytes) % 1_000_000;
        let code_2fa = format!("{code_num:06}");

        let mut eph_sk_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut eph_sk_bytes);
        let approver_eph_secret = StaticSecret::from(eph_sk_bytes);
        let approver_eph_pk = X25519PublicKey::from(&approver_eph_secret);
        eph_sk_bytes.zeroize();

        let req_eph_pk = X25519PublicKey::from(request.requester_ephemeral_pk);
        let shared = approver_eph_secret.diffie_hellman(&req_eph_pk);
        if !shared.was_contributory() {
            return Err(Error::Crypto(
                "Non-contributory X25519 public key in 2FA request".to_string(),
            ));
        }
        let mut sym_key = derive_2fa_transport_key(
            shared.as_bytes(),
            &request.requester_ephemeral_pk,
            approver_eph_pk.as_bytes(),
            &request.nonce,
            &code_2fa,
        )?;

        let mut ephemeral_nonce = [0u8; 12];
        OsRng.fill_bytes(&mut ephemeral_nonce);
        let bundle = ApprovalBundlePlaintext {
            admin_root_secret: vault.admin_root_secret,
            admin_group_pubkeys: self.admin_group_pubkeys.clone(),
            email_hash: *blake3::hash(vault.email.as_bytes()).as_bytes(),
            password_commitment: request.password_commitment,
        };
        let bundle_json = serde_json::to_vec(&bundle)
            .map_err(|e| Error::Crypto(format!("Serialize 2FA bundle failed: {e}")))?;

        let cipher = ChaCha20Poly1305::new(Key::from_slice(&sym_key));
        sym_key.zeroize();
        let aad = build_aad(ADMIN_2FA_AAD_PREFIX, &request.requester_device_id);
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&ephemeral_nonce),
                Payload {
                    msg: &bundle_json,
                    aad: &aad,
                },
            )
            .map_err(|e| Error::Crypto(format!("2FA bundle encryption failed: {e}")))?;

        // Prepend the approver's 32-byte ephemeral X25519 public key to encrypted_bundle
        let mut encrypted_bundle = Vec::with_capacity(32 + ciphertext.len());
        encrypted_bundle.extend_from_slice(approver_eph_pk.as_bytes());
        encrypted_bundle.extend_from_slice(&ciphertext);

        let approver_pubkey = approver_identity.public_key_bytes();
        let approver_device_id = derive_strict_device_id(&approver_pubkey);
        let mut approval = AdminElevationApproval2FA {
            approver_device_id,
            approver_pubkey,
            target_device_id: request.requester_device_id.clone(),
            code_2fa: String::new(), // Never send plaintext 2FA code inside the signed envelope!
            expires_at_unix: now_unix.saturating_add(ADMIN_2FA_TTL_SECS),
            nonce: request.nonce,
            ephemeral_nonce,
            encrypted_bundle,
            signature: Vec::new(),
        };
        let app_msg = elevation_approval_signing_bytes(&approval);
        approval.signature = approver_identity.sign(&app_msg).to_vec();
        Ok((approval, code_2fa))
    }

    pub fn complete_elevation_2fa(
        &mut self,
        approval: &AdminElevationApproval2FA,
        params: ElevationCompletionParams<'_>,
        now_unix: u64,
    ) -> Result<EncryptedAdminVault> {
        if now_unix > approval.expires_at_unix {
            return Err(Error::TokenExpired("2FA approval expired".to_string()));
        }
        if self.consumed_2fa_nonces.contains(&approval.nonce) {
            return Err(Error::Crypto(
                "2FA approval nonce already consumed".to_string(),
            ));
        }

        let own_pubkey = params.requester_identity.public_key_bytes();
        let own_device_id = derive_strict_device_id(&own_pubkey);
        if own_device_id != approval.target_device_id {
            return Err(Error::Crypto(
                "2FA approval target device ID mismatch".to_string(),
            ));
        }
        if !verify_device_id_matches_pubkey(&approval.approver_device_id, &approval.approver_pubkey)
        {
            return Err(Error::Crypto(
                "Approver device ID does not match Ed25519 public key".to_string(),
            ));
        }

        let approver_pk_hex = encode_hex(&approval.approver_pubkey);
        if self.admin_group_pubkeys.is_empty()
            || !self.admin_group_pubkeys.contains(&approver_pk_hex)
        {
            return Err(Error::Crypto(
                "Approver is not an authorized Admin of this group".to_string(),
            ));
        }

        let app_sig: [u8; 64] = approval
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| Error::Crypto("Malformed approval signature".to_string()))?;
        let app_msg = elevation_approval_signing_bytes(approval);
        IdentityKeyPair::verify(&approval.approver_pubkey, &app_msg, &app_sig)?;

        if approval.encrypted_bundle.len() <= 32 {
            return Err(Error::MalformedPayload("Truncated 2FA bundle".to_string()));
        }
        let mut approver_eph_pk_bytes = [0u8; 32];
        approver_eph_pk_bytes.copy_from_slice(&approval.encrypted_bundle[..32]);
        let ciphertext = &approval.encrypted_bundle[32..];

        let req_eph_secret = StaticSecret::from(*params.requester_ephemeral_sk);
        let req_eph_pk = X25519PublicKey::from(&req_eph_secret);
        let approver_eph_pk = X25519PublicKey::from(approver_eph_pk_bytes);
        let shared = req_eph_secret.diffie_hellman(&approver_eph_pk);
        if !shared.was_contributory() {
            return Err(Error::Crypto(
                "Non-contributory X25519 public key in 2FA approval".to_string(),
            ));
        }
        let mut sym_key = derive_2fa_transport_key(
            shared.as_bytes(),
            req_eph_pk.as_bytes(),
            &approver_eph_pk_bytes,
            &approval.nonce,
            params.code_2fa.trim(),
        )?;

        let cipher = ChaCha20Poly1305::new(Key::from_slice(&sym_key));
        sym_key.zeroize();
        let aad = build_aad(ADMIN_2FA_AAD_PREFIX, &own_device_id);
        let plaintext = match cipher.decrypt(
            Nonce::from_slice(&approval.ephemeral_nonce),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        ) {
            Ok(pt) => pt,
            Err(_) => {
                self.failed_attempts = self.failed_attempts.saturating_add(1);
                if self.failed_attempts >= MAX_UNLOCK_FAILURES {
                    self.consumed_2fa_nonces.push(approval.nonce);
                }
                return Err(Error::Crypto("2FA bundle decryption failed".to_string()));
            }
        };

        let bundle: ApprovalBundlePlaintext = serde_json::from_slice(&plaintext)
            .map_err(|e| Error::Crypto(format!("Malformed 2FA bundle JSON: {e}")))?;

        let clean_email = normalize_and_validate_email(params.email)?;
        let email_hash = *blake3::hash(clean_email.as_bytes()).as_bytes();
        if !constant_time_eq(&email_hash, &bundle.email_hash) {
            return Err(Error::Crypto(
                "Email mismatch in 2FA completion".to_string(),
            ));
        }
        let pw_commit =
            compute_password_commitment(&clean_email, params.password, &approval.nonce)?;
        if !constant_time_eq(&pw_commit, &bundle.password_commitment) {
            return Err(Error::Crypto(
                "Password mismatch in 2FA completion".to_string(),
            ));
        }

        self.consumed_2fa_nonces.push(approval.nonce);
        self.is_admin = true;
        self.is_locked = false;
        self.failed_attempts = 0;

        let own_pk_hex = params.requester_identity.public_key_hex();
        self.admin_group_pubkeys = bundle.admin_group_pubkeys;
        if !self.admin_group_pubkeys.contains(&own_pk_hex) {
            self.admin_group_pubkeys.push(own_pk_hex.clone());
        }

        let vault = AdminVault {
            pseudo: format!("admin-{}", &own_device_id[..8.min(own_device_id.len())]),
            email: clean_email,
            admin_root_secret: bundle.admin_root_secret,
            admin_pubkey_hex: own_pk_hex,
            device_id: own_device_id,
            remember_unlock: false,
            created_at_unix: now_unix,
        };
        encrypt_admin_vault(&vault, params.password)
    }
}

pub fn derive_strict_device_id(pubkey: &[u8; 32]) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DEVICE_ID_DOMAIN);
    hasher.update(pubkey);
    let digest = hasher.finalize();
    encode_hex(&digest.as_bytes()[..16])
}

pub fn verify_device_id_matches_pubkey(device_id: &str, pubkey: &[u8; 32]) -> bool {
    let expected = derive_strict_device_id(pubkey);
    constant_time_eq(device_id.as_bytes(), expected.as_bytes())
}

pub fn encrypt_admin_vault(vault: &AdminVault, password: &str) -> Result<EncryptedAdminVault> {
    validate_admin_password(password)?;
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);

    let mut key = derive_argon2_key(password, &salt)?;
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
    key.zeroize();

    let mut plaintext = serde_json::to_vec(vault)
        .map_err(|e| Error::Crypto(format!("Serialize vault failed: {e}")))?;
    let aad = build_aad(ADMIN_VAULT_AAD_PREFIX, &vault.device_id);
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &plaintext,
                aad: &aad,
            },
        )
        .map_err(|e| Error::Crypto(format!("Vault encryption failed: {e}")))?;
    plaintext.zeroize();

    Ok(EncryptedAdminVault {
        salt,
        nonce,
        ciphertext,
        device_id: vault.device_id.clone(),
    })
}

pub fn decrypt_admin_vault(
    encrypted: &EncryptedAdminVault,
    password: &str,
    expected_device_id: &str,
) -> Result<AdminVault> {
    if encrypted.device_id != expected_device_id {
        return Err(Error::Crypto("Vault device ID mismatch".to_string()));
    }
    let mut key = derive_argon2_key(password, &encrypted.salt)?;
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
    key.zeroize();

    let aad = build_aad(ADMIN_VAULT_AAD_PREFIX, expected_device_id);
    let mut plaintext = cipher
        .decrypt(
            Nonce::from_slice(&encrypted.nonce),
            Payload {
                msg: &encrypted.ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| Error::Crypto("Invalid Admin password or tampered vault".to_string()))?;

    let vault: AdminVault = serde_json::from_slice(&plaintext)
        .map_err(|e| Error::Crypto(format!("Malformed decrypted vault: {e}")))?;
    plaintext.zeroize();
    if vault.device_id != expected_device_id {
        return Err(Error::Crypto(
            "Decrypted vault device ID mismatch".to_string(),
        ));
    }
    Ok(vault)
}

fn derive_argon2_key(password: &str, salt: &[u8; 16]) -> Result<[u8; 32]> {
    let params = Params::new(19_456, 2, 1, Some(32))
        .map_err(|e| Error::Crypto(format!("Argon2 params error: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; 32];
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut out)
        .map_err(|e| Error::Crypto(format!("Argon2id KDF failed: {e}")))?;
    Ok(out)
}

fn derive_session_sealing_key(identity: &IdentityKeyPair, device_id: &str) -> [u8; 32] {
    let mut secret_bytes = identity.to_bytes();
    let mut hasher = blake3::Hasher::new();
    hasher.update(ADMIN_SESSION_AAD_PREFIX);
    hasher.update(&secret_bytes);
    hasher.update(device_id.as_bytes());
    secret_bytes.zeroize();
    *hasher.finalize().as_bytes()
}

fn derive_2fa_transport_key(
    shared_secret: &[u8; 32],
    req_eph_pk: &[u8; 32],
    approver_eph_pk: &[u8; 32],
    nonce: &[u8; 16],
    code_2fa: &str,
) -> Result<[u8; 32]> {
    let mut code_key = derive_argon2_key(code_2fa.trim(), nonce)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(ADMIN_2FA_AAD_PREFIX);
    hasher.update(shared_secret);
    hasher.update(req_eph_pk);
    hasher.update(approver_eph_pk);
    hasher.update(nonce);
    hasher.update(&code_key);
    code_key.zeroize();
    Ok(*hasher.finalize().as_bytes())
}

fn compute_password_commitment(
    clean_email: &str,
    password: &str,
    nonce: &[u8; 16],
) -> Result<[u8; 32]> {
    let mut material = String::with_capacity(clean_email.len() + 1 + password.len());
    material.push_str(clean_email);
    material.push(':');
    material.push_str(password);
    let out = derive_argon2_key(&material, nonce)?;
    material.zeroize();
    Ok(out)
}

fn build_aad(prefix: &[u8], device_id: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(prefix.len() + device_id.len());
    aad.extend_from_slice(prefix);
    aad.extend_from_slice(device_id.as_bytes());
    aad
}

fn normalize_and_validate_email(raw: &str) -> Result<String> {
    let clean = raw.trim().to_ascii_lowercase();
    let Some((local, domain)) = clean.split_once('@') else {
        return Err(Error::MalformedPayload(
            "Invalid Admin email address".to_string(),
        ));
    };
    if local.is_empty()
        || domain.is_empty()
        || !domain.contains('.')
        || clean.contains(char::is_whitespace)
    {
        return Err(Error::MalformedPayload(
            "Invalid Admin email address".to_string(),
        ));
    }
    Ok(clean)
}

fn validate_admin_password(password: &str) -> Result<()> {
    if password.chars().count() < MIN_ADMIN_PASSWORD_LEN {
        return Err(Error::MalformedPayload(format!(
            "Admin password must be at least {MIN_ADMIN_PASSWORD_LEN} characters"
        )));
    }
    Ok(())
}

fn elevation_request_signing_bytes(req: &AdminElevationRequest) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"adsinkdns-elev-req-v1");
    out.extend_from_slice(req.requester_device_id.as_bytes());
    out.extend_from_slice(&req.requester_pubkey);
    out.extend_from_slice(&req.requester_ephemeral_pk);
    out.extend_from_slice(req.email.as_bytes());
    out.extend_from_slice(&req.password_commitment);
    out.extend_from_slice(&req.nonce);
    out
}

fn elevation_approval_signing_bytes(app: &AdminElevationApproval2FA) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"adsinkdns-elev-app-v1");
    out.extend_from_slice(app.approver_device_id.as_bytes());
    out.extend_from_slice(&app.approver_pubkey);
    out.extend_from_slice(app.target_device_id.as_bytes());
    out.extend_from_slice(&app.expires_at_unix.to_le_bytes());
    out.extend_from_slice(&app.nonce);
    out.extend_from_slice(&app.ephemeral_nonce);
    out.extend_from_slice(&app.encrypted_bundle);
    out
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
        assert!(mgr
            .setup_admin("", "a@b.fr", "StrongPass#1", &id, false, 100)
            .is_err());
        assert!(mgr
            .setup_admin("admin", "not-an-email", "StrongPass#1", &id, false, 100)
            .is_err());
        assert!(mgr
            .setup_admin("admin", "a@b.fr", "short", &id, false, 100)
            .is_err());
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
        assert!(mgr
            .unlock_with_password(&enc, "WrongPass#1", &dev_a)
            .is_err());
        assert!(mgr
            .unlock_with_password(&enc, "WrongPass#2", &dev_a)
            .is_err());
        assert!(mgr
            .unlock_with_password(&enc, "WrongPass#3", &dev_a)
            .is_err());
        assert!(mgr.failed_attempts >= 3);
        // Even correct password is temporarily locked out after 3 failures
        assert!(mgr
            .unlock_with_password(&enc, "StrongPass#1", &dev_a)
            .is_err());

        // Sealed session token bound to device_id + identity.key
        let mut mgr_remember = AdminAuthManager::new();
        let enc2 = mgr_remember
            .setup_admin("admin", "admin@site.fr", "StrongPass#1", &id_a, true, 100)
            .expect("setup admin remember");
        let vault2 = decrypt_admin_vault(&enc2, "StrongPass#1", &dev_a).expect("decrypt");
        let token = mgr_remember
            .seal_session_token(&vault2, &id_a)
            .expect("seal session");

        assert!(mgr_remember
            .unseal_session_token(&token, &id_a, &dev_a)
            .is_ok());
        // Copying session token to another device/identity must fail
        assert!(mgr_remember
            .unseal_session_token(&token, &id_b, &dev_b)
            .is_err());
    }

    #[test]
    fn test_strict_device_id_uniqueness_binding_and_duplicate_rejection() {
        let id_a = IdentityKeyPair::generate();
        let id_b = IdentityKeyPair::generate();
        let dev_a = derive_strict_device_id(&id_a.public_key_bytes());
        let dev_b = derive_strict_device_id(&id_b.public_key_bytes());

        assert!(!dev_a.is_empty());
        assert_ne!(dev_a, dev_b);
        assert!(verify_device_id_matches_pubkey(
            &dev_a,
            &id_a.public_key_bytes()
        ));
        assert!(!verify_device_id_matches_pubkey(
            &dev_a,
            &id_b.public_key_bytes()
        ));

        let mut mgr = AdminAuthManager::new();
        mgr.register_device_id(&dev_a, &id_a.public_key_bytes())
            .expect("register dev_a");
        // Duplicate device ID or mismatched pubkey must fail
        assert!(mgr
            .register_device_id(&dev_a, &id_a.public_key_bytes())
            .is_err());
        assert!(mgr
            .register_device_id(&dev_b, &id_a.public_key_bytes())
            .is_err());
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
            .setup_admin(
                "solo-admin",
                "solo@site.fr",
                "StrongPass#1",
                &user_id,
                false,
                100
            )
            .is_ok());

        // Managed user bound to an Admin cannot self-promote or create a rogue Admin
        let mut managed = AdminAuthManager::new();
        managed
            .join_as_managed_user(&admin_id.public_key_hex(), &user_dev)
            .expect("join managed");
        assert_eq!(managed.link_mode, AdminRoleLinkMode::Managed);
        assert!(managed.set_device_role_direct("admin").is_err());
        assert!(managed
            .setup_admin(
                "rogue",
                "rogue@site.fr",
                "StrongPass#1",
                &user_id,
                false,
                100
            )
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
            .setup_admin(
                "main-admin",
                "owner@site.fr",
                "MasterPass#2026",
                &admin_id,
                false,
                1000,
            )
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
            .setup_admin(
                "main-admin",
                "owner@site.fr",
                "MasterPass#2026",
                &admin_id,
                false,
                1000,
            )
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
