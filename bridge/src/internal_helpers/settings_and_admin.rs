use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use adsinkdns_core::crypto::admin_auth::{
    derive_strict_device_id, AdminAuthManager, AdminElevationApproval2FA, AdminElevationRequest,
    ElevationCompletionParams,
};

use crate::api::dto::{BridgeError, DashboardStateDto, LanPeerDto};

use super::dashboard_and_sync::{
    get_dashboard_state_inner, list_lan_peers_inner, start_lan_sync_services,
    stop_lan_sync_services,
};
use super::EngineInner;

pub fn set_auto_sync_enabled_inner(
    inner: &Arc<EngineInner>,
    enabled: bool,
) -> Result<DashboardStateDto, BridgeError> {
    inner.ensure_not_shutdown()?;
    inner.auto_sync_enabled.store(enabled, Ordering::Relaxed);
    inner.persist_dns_rules()?;
    get_dashboard_state_inner(inner)
}

pub fn set_open_in_background_inner(
    inner: &Arc<EngineInner>,
    enabled: bool,
) -> Result<DashboardStateDto, BridgeError> {
    inner.ensure_not_shutdown()?;
    inner.open_in_background.store(enabled, Ordering::Relaxed);
    inner.persist_dns_rules()?;
    get_dashboard_state_inner(inner)
}

pub fn set_launch_at_startup_inner(
    inner: &Arc<EngineInner>,
    enabled: bool,
) -> Result<DashboardStateDto, BridgeError> {
    inner.ensure_not_shutdown()?;
    inner.launch_at_startup.store(enabled, Ordering::Relaxed);
    inner.persist_dns_rules()?;
    get_dashboard_state_inner(inner)
}

pub fn set_android_notifications_enabled_inner(
    inner: &Arc<EngineInner>,
    enabled: bool,
) -> Result<DashboardStateDto, BridgeError> {
    inner.ensure_not_shutdown()?;
    inner
        .android_notifications_enabled
        .store(enabled, Ordering::Relaxed);
    inner.persist_dns_rules()?;
    get_dashboard_state_inner(inner)
}

pub fn set_device_role_inner(
    inner: &Arc<EngineInner>,
    role: String,
) -> Result<DashboardStateDto, BridgeError> {
    inner.ensure_not_shutdown()?;
    let normalized = role.trim().to_ascii_lowercase();
    if normalized != "admin" && normalized != "user" {
        return Err(BridgeError::MalformedPayload(format!(
            "Invalid device role: {role}"
        )));
    }
    {
        let mut auth = inner.admin_auth.write().unwrap_or_else(|p| p.into_inner());
        auth.set_device_role_direct(&normalized)
            .map_err(BridgeError::from)?;
    }
    *inner.device_role.write().unwrap_or_else(|p| p.into_inner()) = normalized;
    inner.persist_dns_rules()?;
    get_dashboard_state_inner(inner)
}

pub fn set_extended_safesearch_enabled_inner(
    inner: &Arc<EngineInner>,
    enabled: bool,
) -> Result<DashboardStateDto, BridgeError> {
    inner.ensure_not_shutdown()?;
    inner
        .extended_safesearch_enabled
        .store(enabled, Ordering::Relaxed);
    inner.persist_dns_rules()?;
    get_dashboard_state_inner(inner)
}

pub fn setup_admin_account_inner(
    inner: &Arc<EngineInner>,
    pseudo: String,
    email: String,
    password: String,
    remember_unlock: bool,
) -> Result<DashboardStateDto, BridgeError> {
    inner.ensure_not_shutdown()?;
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let encrypted = {
        let id_snap = inner.identity_clone();
        let dev_id_snap = inner.device_id_str();
        let mut auth = inner.admin_auth.write().unwrap_or_else(|p| p.into_inner());
        if auth.is_locked {
            return Err(BridgeError::Crypto(
                "Admin vault is locked — unlock before modifying Admin account".to_string(),
            ));
        }
        let enc = auth.setup_admin(
            &pseudo,
            &email,
            &password,
            &id_snap,
            remember_unlock,
            now_unix,
        )?;
        if remember_unlock {
            let vault = adsinkdns_core::crypto::admin_auth::decrypt_admin_vault(
                &enc,
                &password,
                &dev_id_snap,
            )?;
            let tok = auth.seal_session_token(&vault, &id_snap)?;
            inner.store.save_admin_session(&tok)?;
        } else {
            inner.store.delete_admin_session()?;
        }
        enc
    };
    inner.store.save_admin_vault(&encrypted)?;
    *inner.device_name.write().unwrap_or_else(|p| p.into_inner()) = pseudo.trim().to_string();
    *inner.device_role.write().unwrap_or_else(|p| p.into_inner()) = "admin".to_string();
    inner.persist_dns_rules()?;
    get_dashboard_state_inner(inner)
}

pub fn unlock_admin_inner(
    inner: &Arc<EngineInner>,
    password: String,
) -> Result<DashboardStateDto, BridgeError> {
    inner.ensure_not_shutdown()?;
    let vault = inner
        .store
        .load_admin_vault()?
        .ok_or_else(|| BridgeError::Storage("No encrypted Admin vault found".to_string()))?;
    let dev_id_snap = inner.device_id_str();
    let mut auth = inner.admin_auth.write().unwrap_or_else(|p| p.into_inner());
    auth.unlock_with_password(&vault, &password, &dev_id_snap)?;
    drop(auth);
    get_dashboard_state_inner(inner)
}

pub fn lock_admin_inner(inner: &Arc<EngineInner>) -> Result<DashboardStateDto, BridgeError> {
    inner.ensure_not_shutdown()?;
    {
        let mut auth = inner.admin_auth.write().unwrap_or_else(|p| p.into_inner());
        auth.is_locked = true;
    }
    inner.store.delete_admin_session()?;
    get_dashboard_state_inner(inner)
}

pub fn set_admin_remember_unlock_inner(
    inner: &Arc<EngineInner>,
    enabled: bool,
    password: String,
) -> Result<DashboardStateDto, BridgeError> {
    inner.ensure_not_shutdown()?;
    if !enabled {
        inner.store.delete_admin_session()?;
        return get_dashboard_state_inner(inner);
    }
    let encrypted = inner
        .store
        .load_admin_vault()?
        .ok_or_else(|| BridgeError::Storage("No encrypted Admin vault found".to_string()))?;
    let dev_id_snap = inner.device_id_str();
    let id_snap = inner.identity_clone();
    let mut decrypted = {
        let mut auth = inner.admin_auth.write().unwrap_or_else(|p| p.into_inner());
        auth.unlock_with_password(&encrypted, &password, &dev_id_snap)?
    };
    decrypted.remember_unlock = true;
    let updated = adsinkdns_core::crypto::admin_auth::encrypt_admin_vault(&decrypted, &password)?;
    inner.store.save_admin_vault(&updated)?;
    let auth = inner.admin_auth.read().unwrap_or_else(|p| p.into_inner());
    let tok = auth.seal_session_token(&decrypted, &id_snap)?;
    drop(auth);
    inner.store.save_admin_session(&tok)?;
    get_dashboard_state_inner(inner)
}

pub fn join_as_managed_user_inner(
    inner: &Arc<EngineInner>,
    admin_pubkey_hex: String,
) -> Result<DashboardStateDto, BridgeError> {
    inner.ensure_not_shutdown()?;
    {
        let dev_id_snap = inner.device_id_str();
        let mut auth = inner.admin_auth.write().unwrap_or_else(|p| p.into_inner());
        auth.join_as_managed_user(&admin_pubkey_hex, &dev_id_snap)?;
    }
    *inner.device_role.write().unwrap_or_else(|p| p.into_inner()) = "user".to_string();
    inner.persist_dns_rules()?;
    get_dashboard_state_inner(inner)
}

pub fn create_admin_elevation_request_inner(
    inner: &Arc<EngineInner>,
    email: String,
    password: String,
) -> Result<String, BridgeError> {
    inner.ensure_not_shutdown()?;
    let id_snap = inner.identity_clone();
    let auth = inner.admin_auth.read().unwrap_or_else(|p| p.into_inner());
    let (req, eph_sk) = auth.create_elevation_request(&id_snap, &email, &password)?;
    drop(auth);
    let payload = serde_json::json!({
        "request": req,
        "ephemeral_sk": hex_encode_32(&eph_sk),
    });
    serde_json::to_string(&payload).map_err(|e| BridgeError::MalformedPayload(e.to_string()))
}

pub fn approve_admin_elevation_2fa_inner(
    inner: &Arc<EngineInner>,
    request_json: String,
    password: String,
) -> Result<String, BridgeError> {
    inner.ensure_not_shutdown()?;
    let req: AdminElevationRequest = serde_json::from_str(&request_json)
        .map_err(|e| BridgeError::MalformedPayload(format!("Invalid elevation request: {e}")))?;
    let encrypted = inner
        .store
        .load_admin_vault()?
        .ok_or_else(|| BridgeError::Storage("No encrypted Admin vault found".to_string()))?;
    let dev_id_snap = inner.device_id_str();
    let id_snap = inner.identity_clone();
    let vault = {
        let mut auth = inner.admin_auth.write().unwrap_or_else(|p| p.into_inner());
        auth.unlock_with_password(&encrypted, &password, &dev_id_snap)?
    };
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let auth = inner.admin_auth.read().unwrap_or_else(|p| p.into_inner());
    let (approval, code_2fa) = auth.approve_elevation_2fa(&id_snap, &req, &vault, now_unix)?;
    drop(auth);
    let payload = serde_json::json!({
        "approval": approval,
        "code_2fa": code_2fa,
    });
    serde_json::to_string(&payload).map_err(|e| BridgeError::MalformedPayload(e.to_string()))
}

pub fn complete_admin_elevation_2fa_inner(
    inner: &Arc<EngineInner>,
    approval_json: String,
    ephemeral_sk_hex: String,
    email: String,
    password: String,
    code_2fa: String,
) -> Result<DashboardStateDto, BridgeError> {
    inner.ensure_not_shutdown()?;
    let approval: AdminElevationApproval2FA = serde_json::from_str(&approval_json)
        .map_err(|e| BridgeError::MalformedPayload(format!("Invalid 2FA approval: {e}")))?;
    let sk_vec = hex_decode_32(&ephemeral_sk_hex)?;
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let encrypted = {
        let id_snap = inner.identity_clone();
        let mut auth = inner.admin_auth.write().unwrap_or_else(|p| p.into_inner());
        auth.complete_elevation_2fa(
            &approval,
            ElevationCompletionParams {
                requester_identity: &id_snap,
                requester_ephemeral_sk: &sk_vec,
                email: &email,
                password: &password,
                code_2fa: &code_2fa,
            },
            now_unix,
        )?
    };
    inner.store.save_admin_vault(&encrypted)?;
    *inner.device_role.write().unwrap_or_else(|p| p.into_inner()) = "admin".to_string();
    inner.persist_dns_rules()?;
    get_dashboard_state_inner(inner)
}

fn hex_encode_32(bytes: &[u8; 32]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(64);
    for b in bytes {
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn hex_decode_32(hex: &str) -> Result<[u8; 32], BridgeError> {
    let clean = hex.trim();
    if clean.len() != 64 {
        return Err(BridgeError::MalformedPayload(
            "Expected 64-char hex ephemeral key".to_string(),
        ));
    }
    let mut out = [0u8; 32];
    for (idx, chunk) in clean.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let s = std::str::from_utf8(chunk)
            .map_err(|_| BridgeError::MalformedPayload("Invalid hex UTF-8".to_string()))?;
        out[idx] = u8::from_str_radix(s, 16)
            .map_err(|_| BridgeError::MalformedPayload("Invalid hex byte".to_string()))?;
    }
    Ok(out)
}

pub fn set_onboarding_completed_inner(
    inner: &Arc<EngineInner>,
    completed: bool,
) -> Result<DashboardStateDto, BridgeError> {
    inner.ensure_not_shutdown()?;
    inner
        .onboarding_completed
        .store(completed, Ordering::Relaxed);
    inner.persist_dns_rules()?;
    if completed && inner.lan_sync_enabled.load(Ordering::Relaxed) {
        stop_lan_sync_services(inner);
        let _ = start_lan_sync_services(inner, 15354);
    }
    get_dashboard_state_inner(inner)
}

pub fn set_device_name_inner(
    inner: &Arc<EngineInner>,
    name: String,
) -> Result<DashboardStateDto, BridgeError> {
    inner.ensure_not_shutdown()?;
    let trimmed = name.trim().to_string();
    if trimmed.is_empty() {
        return Err(BridgeError::MalformedPayload(
            "Device name cannot be empty".to_string(),
        ));
    }
    *inner.device_name.write().unwrap_or_else(|p| p.into_inner()) = trimmed;
    inner.persist_settings()?;
    if inner.lan_sync_enabled.load(Ordering::Relaxed) {
        stop_lan_sync_services(inner);
        let _ = start_lan_sync_services(inner, 15354);
    }
    get_dashboard_state_inner(inner)
}

pub fn reset_app_state_inner(inner: &Arc<EngineInner>) -> Result<DashboardStateDto, BridgeError> {
    inner.ensure_not_shutdown()?;
    inner.ensure_policy_writable()?;
    stop_lan_sync_services(inner);
    inner.lan_sync_enabled.store(false, Ordering::Relaxed);
    inner.auto_sync_enabled.store(false, Ordering::Relaxed);
    inner.onboarding_completed.store(false, Ordering::Relaxed);
    *inner.device_role.write().unwrap_or_else(|p| p.into_inner()) = "user".to_string();
    *inner.device_name.write().unwrap_or_else(|p| p.into_inner()) = "AdSinkDNS".to_string();
    *inner
        .last_sync_at_unix
        .lock()
        .unwrap_or_else(|p| p.into_inner()) = None;
    *inner
        .last_sync_peer_id
        .lock()
        .unwrap_or_else(|p| p.into_inner()) = None;
    *inner
        .last_sync_peer_name
        .lock()
        .unwrap_or_else(|p| p.into_inner()) = None;
    *inner
        .last_synced_config_hash
        .lock()
        .unwrap_or_else(|p| p.into_inner()) = None;
    inner
        .revoked_lan_peer_ids
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clear();
    {
        let mut auth = inner.admin_auth.write().unwrap_or_else(|p| p.into_inner());
        *auth = AdminAuthManager::new();
    }
    let _ = inner.store.save_trusted_peers(&[]);
    let _ = inner.store.delete_admin_vault();
    let _ = inner.store.delete_admin_session();
    if let Ok(new_identity) = inner.store.rotate_identity() {
        let new_pk_hex = new_identity.public_key_hex();
        let new_dev_id = format!("dev_{}", &new_pk_hex[..12]);
        let new_strict_id = derive_strict_device_id(&new_identity.public_key_bytes());
        *inner.identity.write().unwrap_or_else(|p| p.into_inner()) = new_identity;
        *inner.dev_id.write().unwrap_or_else(|p| p.into_inner()) = new_dev_id;
        *inner.device_id.write().unwrap_or_else(|p| p.into_inner()) = new_strict_id;
    }
    {
        let mut dns = inner.dns_filter.write().unwrap_or_else(|p| p.into_inner());
        let _ = dns.apply_config_sync(&[1, 2, 3, 4], &[], &[], true);
    }
    inner.persist_dns_rules()?;
    inner.persist_settings()?;
    inner.lan_peer_notify.notify_waiters();
    inner.broadcast_state();
    get_dashboard_state_inner(inner)
}

pub fn revoke_lan_peer_inner(
    inner: &Arc<EngineInner>,
    peer_dev_id: String,
) -> Result<Vec<LanPeerDto>, BridgeError> {
    inner.ensure_not_shutdown()?;
    let trimmed = peer_dev_id.trim().to_string();
    if trimmed.is_empty() {
        return Err(BridgeError::MalformedPayload(
            "peer_dev_id cannot be empty".to_string(),
        ));
    }
    let _ = inner.store.remove_trusted_peer(&trimmed);
    {
        let mut revoked = inner
            .revoked_lan_peer_ids
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if !revoked.iter().any(|id| id == &trimmed) {
            revoked.push(trimmed.clone());
        }
    }
    {
        let mut last_id = inner
            .last_sync_peer_id
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if last_id.as_deref() == Some(trimmed.as_str()) {
            *last_id = None;
            *inner
                .last_sync_peer_name
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = None;
        }
    }
    inner.persist_dns_rules()?;
    inner.lan_peer_notify.notify_waiters();
    list_lan_peers_inner(inner)
}

pub fn clear_revoked_lan_peers_inner(
    inner: &Arc<EngineInner>,
) -> Result<Vec<LanPeerDto>, BridgeError> {
    inner.ensure_not_shutdown()?;
    inner
        .revoked_lan_peer_ids
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clear();
    inner.persist_dns_rules()?;
    inner.lan_peer_notify.notify_waiters();
    list_lan_peers_inner(inner)
}

pub(crate) fn filter_lan_peers(
    peers: Vec<adsinkdns_core::net::DiscoveredPeer>,
    revoked_ids: &[String],
    own_dev_id: &str,
    onboarding_completed: bool,
    now: u64,
) -> Vec<LanPeerDto> {
    if !onboarding_completed {
        return Vec::new();
    }
    peers
        .into_iter()
        .filter(|p| p.dev_id != own_dev_id && !revoked_ids.iter().any(|r| r == &p.dev_id))
        .map(|p| LanPeerDto {
            dev_id: p.dev_id,
            dev_name: p.dev_name,
            role: "user".to_string(),
            ip: p.ip.to_string(),
            port: p.port,
            last_seen_secs_ago: now.saturating_sub(p.last_seen_unix),
        })
        .collect()
}
