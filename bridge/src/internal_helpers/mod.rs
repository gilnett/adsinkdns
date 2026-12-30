use std::collections::{HashMap, VecDeque};
use std::fs;
#[cfg(target_os = "windows")]
use std::net::Ipv4Addr;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::runtime::{Builder as RuntimeBuilder, Runtime};
use tokio::sync::{mpsc, watch, Notify};

use adsinkdns_core::crypto::admin_auth::{
    derive_strict_device_id, AdminAuthManager, AdminRoleLinkMode,
};
use adsinkdns_core::crypto::IdentityKeyPair;
use adsinkdns_core::dns::{
    DnsFilterEngine, DnsProxyConfig, DnsProxyServer, DnsQueryLog, DnsServerMetrics,
};
use adsinkdns_core::firewall::FirewallPolicyEngine;
use adsinkdns_core::net::{LanDiscoveryService, PeerSessionListener};
use adsinkdns_core::storage::{
    AppSettings, LocalStore, PersistedCustomFilterUrl, PersistedDnsRules, PersistedFirewallRules,
    PersistedV02Config, ThemePreference, CURRENT_CONFIG_SCHEMA_VERSION,
};
use adsinkdns_core::transfer::TransferManifest;

use crate::api::dto::{
    BridgeError, EngineStateDto, NetworkLogEventDto, PeerMessageDto, ProtectionStatus,
    ThemeModePreference, TransferProgressDto,
};

use dashboard_and_sync::is_user_paired_to_admin;

pub(super) const CONTROL_CHANNEL_CAPACITY: usize = 256;
pub(super) const LOSSY_LOG_CHANNEL_CAPACITY: usize = 256;
pub(super) const PROGRESS_CHANNEL_CAPACITY: usize = 512;
pub(super) const MESSAGE_CHANNEL_CAPACITY: usize = 128;

static GLOBAL_RUNTIME: OnceLock<Runtime> = OnceLock::new();
static ENGINE_REGISTRY: OnceLock<Mutex<HashMap<String, Arc<EngineInner>>>> = OnceLock::new();
static PENDING_TRANSFERS: OnceLock<Mutex<HashMap<String, Arc<StagedTransfer>>>> = OnceLock::new();
pub(super) static NEXT_SEQ_ID: AtomicU64 = AtomicU64::new(1);

pub fn global_runtime() -> &'static Runtime {
    GLOBAL_RUNTIME.get_or_init(|| {
        RuntimeBuilder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .thread_name("adsinkdns-bridge-rt")
            .build()
            .expect("invariant: global Tokio runtime initializes cleanly")
    })
}

pub(super) fn engine_registry() -> &'static Mutex<HashMap<String, Arc<EngineInner>>> {
    ENGINE_REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(super) fn pending_transfers() -> &'static Mutex<HashMap<String, Arc<StagedTransfer>>> {
    PENDING_TRANSFERS.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn encode_hex_bytes(bytes: &[u8]) -> String {
    use std::fmt::Write as FmtWrite;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn decode_hex_fixed<const N: usize>(
    hex_str: &str,
    label: &str,
) -> Result<[u8; N], BridgeError> {
    let trimmed = hex_str.trim();
    if !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(BridgeError::MalformedPayload(format!(
            "Non-hex character in {label}"
        )));
    }
    if trimmed.len() != N * 2 {
        return Err(BridgeError::MalformedPayload(format!(
            "{label} must be {} hex chars, got {}",
            N * 2,
            trimmed.len()
        )));
    }
    let bytes: Vec<u8> = (0..N)
        .map(|idx| {
            let slice = &trimmed[idx * 2..idx * 2 + 2];
            u8::from_str_radix(slice, 16).map_err(|e| {
                BridgeError::MalformedPayload(format!("Invalid hex byte in {label}: {e}"))
            })
        })
        .collect::<Result<Vec<u8>, BridgeError>>()?;
    bytes.try_into().map_err(|_| {
        BridgeError::MalformedPayload(format!(
            "{label} must be {} hex chars, got {}",
            N * 2,
            trimmed.len()
        ))
    })
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[derive(Debug, Clone)]
pub struct ActivePairingEntry {
    pub peer_dev_id: String,
    pub peer_dev_name: String,
    pub peer_ip: String,
    pub peer_port: u16,
    pub peer_pk_hex: String,
    pub sas_code: String,
    pub failed_attempts: u8,
    pub locked_out: bool,
    pub verified: bool,
}

pub struct LogSubscriberEntry {
    pub tx: mpsc::Sender<NetworkLogEventDto>,
    pub overflow_ring: Arc<Mutex<VecDeque<NetworkLogEventDto>>>,
    pub notify: Arc<Notify>,
}

pub struct StagedTransfer {
    pub transfer_id: String,
    pub sender_dev_id: String,
    pub target_peer_id: String,
    pub source_path: PathBuf,
    pub manifest: TransferManifest,
    pub paused: AtomicBool,
    pub cancelled: AtomicBool,
    pub simulated_corrupt_chunk: Mutex<Option<u32>>,
    pub chunk_statuses: Mutex<Vec<u8>>,
    pub save_dir: Mutex<Option<PathBuf>>,
    pub sender_engine: Arc<EngineInner>,
    pub receiver_engine: Mutex<Option<Arc<EngineInner>>>,
    pub worker_running: AtomicBool,
}

pub struct EngineInner {
    pub dev_id: RwLock<String>,
    pub device_id: RwLock<String>,
    pub device_name: RwLock<String>,
    pub data_dir: PathBuf,
    pub dns_port: u16,
    pub p2p_port: u16,
    pub started_at_unix_secs: u64,
    pub store: LocalStore,
    pub identity: RwLock<IdentityKeyPair>,
    pub is_shutdown: AtomicBool,
    pub status: RwLock<ProtectionStatus>,
    pub kill_switch_armed: AtomicBool,
    pub screen_off_cutoff: AtomicBool,
    pub lan_sync_enabled: AtomicBool,
    pub auto_sync_enabled: AtomicBool,
    pub sync_include_settings: AtomicBool,
    pub open_in_background: AtomicBool,
    pub launch_at_startup: AtomicBool,
    pub desired_shield_active: AtomicBool,
    pub android_notifications_enabled: AtomicBool,
    pub device_role: RwLock<String>,
    pub admin_auth: RwLock<AdminAuthManager>,
    pub onboarding_completed: AtomicBool,
    pub last_sync_at_unix: Mutex<Option<u64>>,
    pub last_sync_peer_id: Mutex<Option<String>>,
    pub last_sync_peer_name: Mutex<Option<String>>,
    pub last_synced_config_hash: Mutex<Option<String>>,
    pub lan_discovery: Mutex<Option<LanDiscoveryService>>,
    pub lan_peer_notify: Arc<Notify>,
    pub revoked_lan_peer_ids: Mutex<Vec<String>>,
    pub lan_tcp_shutdown_tx: Mutex<Option<watch::Sender<bool>>>,
    pub lan_tcp_port: Mutex<Option<u16>>,
    pub safesearch_enabled: Arc<AtomicBool>,
    pub extended_safesearch_enabled: Arc<AtomicBool>,
    pub pause_until_unix_ms: AtomicU64,
    pub download_mbps_bits: AtomicU64,
    pub upload_mbps_bits: AtomicU64,
    pub theme: RwLock<ThemeModePreference>,
    pub dns_filter: Arc<RwLock<DnsFilterEngine>>,
    pub dns_metrics: Arc<DnsServerMetrics>,
    pub firewall: RwLock<FirewallPolicyEngine>,
    pub known_apps: RwLock<Vec<(String, String)>>,
    pub pairing_sessions: Mutex<HashMap<String, ActivePairingEntry>>,
    pub dns_shutdown_tx: Mutex<Option<watch::Sender<bool>>>,
    pub dns_task_handle: Mutex<Option<tokio::task::JoinHandle<()>>>,
    pub dns53_shutdown_tx: Mutex<Option<watch::Sender<bool>>>,
    pub dns53_task_handle: Mutex<Option<tokio::task::JoinHandle<()>>>,
    pub dns53_v6_shutdown_tx: Mutex<Option<watch::Sender<bool>>>,
    pub dns53_v6_task_handle: Mutex<Option<tokio::task::JoinHandle<()>>>,
    pub dns53_active: AtomicBool,
    pub bound_dns_port: std::sync::atomic::AtomicU16,
    pub p2p_shutdown_tx: Mutex<Option<watch::Sender<bool>>>,
    pub state_subscribers: Mutex<Vec<mpsc::Sender<EngineStateDto>>>,
    pub log_subscribers: Mutex<Vec<LogSubscriberEntry>>,
    pub progress_subscribers: Mutex<Vec<mpsc::Sender<TransferProgressDto>>>,
    pub message_subscribers: Mutex<Vec<mpsc::Sender<PeerMessageDto>>>,
    pub recent_messages: Mutex<Vec<PeerMessageDto>>,
    pub dropped_logs_count: Arc<AtomicU64>,
    #[cfg(test)]
    pub test_clock_override_ms: AtomicU64,
}

impl EngineInner {
    pub fn dev_id_str(&self) -> String {
        self.dev_id
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub fn device_id_str(&self) -> String {
        self.device_id
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub fn identity_clone(&self) -> IdentityKeyPair {
        self.identity
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub fn device_name_str(&self) -> String {
        self.device_name
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub fn ensure_not_shutdown(&self) -> Result<(), BridgeError> {
        if self.is_shutdown.load(Ordering::SeqCst) {
            return Err(BridgeError::Network(
                "AdSinkDnsEngine has been shut down".to_string(),
            ));
        }
        Ok(())
    }

    pub fn current_unix_ms(&self) -> u64 {
        #[cfg(test)]
        {
            let override_ms = self.test_clock_override_ms.load(Ordering::SeqCst);
            if override_ms > 0 {
                return override_ms;
            }
        }
        now_unix_ms()
    }

    pub fn current_unix_secs(&self) -> u64 {
        #[cfg(test)]
        {
            let override_ms = self.test_clock_override_ms.load(Ordering::SeqCst);
            if override_ms > 0 {
                return override_ms / 1000;
            }
        }
        now_unix_secs()
    }

    pub fn snapshot_state(&self) -> EngineStateDto {
        let status = *self
            .status
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let now_ms = self.current_unix_ms();
        let pause_until = self.pause_until_unix_ms.load(Ordering::Relaxed);
        let pause_remaining_secs = if status == ProtectionStatus::Paused && pause_until > now_ms {
            (pause_until - now_ms).div_ceil(1000)
        } else {
            0
        };
        let peers_count = self
            .store
            .load_trusted_peers()
            .map(|v| u32::try_from(v.len()).unwrap_or(u32::MAX))
            .unwrap_or(0);
        let dl = f64::from_bits(self.download_mbps_bits.load(Ordering::Relaxed));
        let ul = f64::from_bits(self.upload_mbps_bits.load(Ordering::Relaxed));

        EngineStateDto {
            status,
            kill_switch_armed: self.kill_switch_armed.load(Ordering::Relaxed),
            screen_off_cutoff: self.screen_off_cutoff.load(Ordering::Relaxed),
            pause_remaining_secs,
            active_peers_count: peers_count,
            download_mbps: dl,
            upload_mbps: ul,
            memory_mb: 18.4,
        }
    }

    pub fn broadcast_state(&self) {
        let dto = self.snapshot_state();
        let mut subs = self
            .state_subscribers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        subs.retain(|tx| tx.try_send(dto.clone()).is_ok());
    }

    pub fn emit_log_event(&self, mut event: NetworkLogEventDto) {
        let mut subs = self
            .log_subscribers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        event.dropped_count = self.dropped_logs_count.load(Ordering::Relaxed);

        let mut closed_indices = Vec::new();
        for (idx, sub) in subs.iter().enumerate() {
            if sub.tx.is_closed() {
                closed_indices.push(idx);
                continue;
            }
            let has_overflow = {
                let ring = sub
                    .overflow_ring
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                !ring.is_empty()
            };
            if !has_overflow {
                match sub.tx.try_send(event.clone()) {
                    Ok(()) => continue,
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        closed_indices.push(idx);
                        continue;
                    }
                    Err(mpsc::error::TrySendError::Full(_)) => {}
                }
            }
            let new_dropped = self.dropped_logs_count.fetch_add(1, Ordering::Relaxed) + 1;
            event.dropped_count = new_dropped;
            {
                let mut ring = sub
                    .overflow_ring
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if ring.len() >= LOSSY_LOG_CHANNEL_CAPACITY {
                    let _ = ring.pop_front();
                }
                ring.push_back(event.clone());
            }
            sub.notify.notify_one();
        }
        for idx in closed_indices.into_iter().rev() {
            subs.remove(idx);
        }
    }

    pub fn emit_transfer_progress(&self, dto: TransferProgressDto) {
        let mut subs = self
            .progress_subscribers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        subs.retain(|tx| tx.try_send(dto.clone()).is_ok());
    }

    pub fn emit_peer_message(&self, dto: PeerMessageDto) {
        {
            let mut msgs = self
                .recent_messages
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            msgs.push(dto.clone());
        }
        let mut subs = self
            .message_subscribers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        subs.retain(|tx| tx.try_send(dto.clone()).is_ok());
    }

    pub fn persist_settings(&self) -> Result<(), BridgeError> {
        let theme = *self
            .theme
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let status = *self
            .status
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let settings = AppSettings {
            device_name: self.device_name_str(),
            theme: match theme {
                ThemeModePreference::Dark => ThemePreference::Dark,
                ThemeModePreference::Light => ThemePreference::Light,
            },
            protection_enabled: status == ProtectionStatus::Active,
            kill_switch_enabled: self.kill_switch_armed.load(Ordering::Relaxed),
            block_screen_off_enabled: self.screen_off_cutoff.load(Ordering::Relaxed),
            listen_port: self.p2p_port,
            dns_port: self.dns_port,
        };
        self.store.save_settings(&settings)?;
        Ok(())
    }

    pub fn snapshot_v02_config(&self) -> PersistedV02Config {
        let safesearch = self.safesearch_enabled.load(Ordering::Relaxed);
        let guard = self
            .dns_filter
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let custom_filter_urls = guard
            .custom_lists()
            .iter()
            .enumerate()
            .map(|(idx, item)| PersistedCustomFilterUrl {
                id: u16::try_from(100 + idx).unwrap_or(100),
                name: format!("Custom #{}", idx + 1),
                url: item.url.clone(),
                enabled: item.enabled,
                rules_count: item.rules_count,
            })
            .collect();
        let custom_domains = guard
            .custom_domains()
            .iter()
            .filter(|r| r.enabled)
            .map(|r| r.domain.clone())
            .collect();
        let (user_link_mode, admin_group_pubkeys) = {
            let auth = self.admin_auth.read().unwrap_or_else(|p| p.into_inner());
            let mode = match auth.link_mode {
                AdminRoleLinkMode::Managed => "managed".to_string(),
                AdminRoleLinkMode::Standalone => "standalone".to_string(),
            };
            (mode, auth.admin_group_pubkeys.clone())
        };
        PersistedV02Config {
            schema_version: CURRENT_CONFIG_SCHEMA_VERSION,
            lan_sync_enabled: self.lan_sync_enabled.load(Ordering::Relaxed),
            safe_search_enabled: safesearch,
            extended_safesearch_enabled: self.extended_safesearch_enabled.load(Ordering::Relaxed),
            enabled_catalog_ids: guard.enabled_catalog_ids(),
            custom_filter_urls,
            custom_domains,
            allowlist: guard.allowlist_rules(),
            auto_sync_enabled: self.auto_sync_enabled.load(Ordering::Relaxed),
            open_in_background: self.open_in_background.load(Ordering::Relaxed),
            launch_at_startup: self.launch_at_startup.load(Ordering::Relaxed),
            desired_shield_active: Some(self.desired_shield_active.load(Ordering::Relaxed)),
            android_notifications_enabled: self
                .android_notifications_enabled
                .load(Ordering::Relaxed),
            device_role: self
                .device_role
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone(),
            user_link_mode,
            admin_group_pubkeys,
            onboarding_completed: self.onboarding_completed.load(Ordering::Relaxed),
            last_sync_at_unix: *self
                .last_sync_at_unix
                .lock()
                .unwrap_or_else(|p| p.into_inner()),
            last_sync_peer_id: self
                .last_sync_peer_id
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone(),
            last_sync_peer_name: self
                .last_sync_peer_name
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone(),
            last_synced_config_hash: self
                .last_synced_config_hash
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone(),
            revoked_lan_peer_ids: self
                .revoked_lan_peer_ids
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone(),
        }
    }

    pub fn ensure_admin_unlocked(&self) -> Result<(), BridgeError> {
        let locked = self
            .admin_auth
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .is_locked;
        if locked {
            return Err(BridgeError::Crypto(
                "Admin Lock is active — unlock Admin first".to_string(),
            ));
        }
        Ok(())
    }

    pub fn ensure_policy_writable(&self) -> Result<(), BridgeError> {
        self.ensure_admin_unlocked()?;
        let is_user = self
            .device_role
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .eq_ignore_ascii_case("user");
        if is_user {
            let is_managed = self
                .admin_auth
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .link_mode
                == AdminRoleLinkMode::Managed;
            let has_paired_admin = self
                .last_sync_peer_id
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .as_deref()
                .map(|s| !s.is_empty())
                .unwrap_or(false)
                || self
                    .last_sync_peer_name
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .as_deref()
                    .map(|s| !s.is_empty())
                    .unwrap_or(false);
            if is_managed || has_paired_admin {
                return Err(BridgeError::Crypto(
                    "Policy is managed by the paired Admin — Admin authorization required"
                        .to_string(),
                ));
            }
        }
        Ok(())
    }

    pub fn persist_dns_rules(&self) -> Result<(), BridgeError> {
        let safesearch = self.safesearch_enabled.load(Ordering::Relaxed);
        let rules = {
            let guard = self
                .dns_filter
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let _ = guard.save_binary_index(&self.store.filter_index_path());
            PersistedDnsRules::from_engine(&guard, Some(self.dns_port), safesearch)
        };
        let v02_cfg = self.snapshot_v02_config();
        self.store.save_dns_rules(&rules)?;
        self.store.save_v02_config(&v02_cfg)?;
        Ok(())
    }

    pub fn persist_firewall_rules(&self) -> Result<(), BridgeError> {
        let now = now_unix_secs();
        let screen_off = self.screen_off_cutoff.load(Ordering::Relaxed);
        let rules = {
            let guard = self
                .firewall
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            PersistedFirewallRules::from_engine(&guard, screen_off, now)
        };
        self.store.save_firewall_rules(&rules)?;
        Ok(())
    }

    pub fn register_known_app(&self, app_id: &str) {
        if app_id.trim().is_empty() {
            return;
        }
        let mut apps = self
            .known_apps
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !apps.iter().any(|(id, _)| id == app_id) {
            let friendly = friendly_app_name(app_id);
            apps.push((app_id.to_string(), friendly));
        }
    }
}

pub(super) fn friendly_app_name(app_id: &str) -> String {
    match app_id {
        "com.suspect.app" => "Suspect Tracker".to_string(),
        "com.video.stream" => "Flux Vidéo HD".to_string(),
        "com.sync.notes" => "Notes Locales".to_string(),
        "com.browser.app" => "Navigateur Web".to_string(),
        _ => {
            let tail = app_id.rsplit('.').next().unwrap_or(app_id);
            let mut chars = tail.chars();
            match chars.next() {
                Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
                None => app_id.to_string(),
            }
        }
    }
}

pub(super) fn validate_data_dir_path(data_dir: &Path) -> Result<(), BridgeError> {
    if data_dir.as_os_str().is_empty() {
        return Err(BridgeError::Storage(
            "data_dir path cannot be empty".to_string(),
        ));
    }
    if data_dir.exists() && data_dir.is_file() {
        return Err(BridgeError::Storage(format!(
            "data_dir points to an existing regular file: {}",
            data_dir.display()
        )));
    }
    let mut ancestor = data_dir.parent();
    while let Some(parent) = ancestor {
        if !parent.as_os_str().is_empty() && parent.exists() && parent.is_file() {
            return Err(BridgeError::Storage(format!(
                "data_dir parent is a regular file: {}",
                parent.display()
            )));
        }
        ancestor = parent.parent();
    }
    Ok(())
}

pub async fn init_engine_inner(
    data_dir: String,
    device_name: String,
    dns_port: u16,
) -> Result<Arc<EngineInner>, BridgeError> {
    init_engine_inner_with_options(data_dir, device_name, dns_port, true).await
}

pub async fn init_engine_inner_with_options(
    data_dir: String,
    device_name: String,
    dns_port: u16,
    start_lan_sync: bool,
) -> Result<Arc<EngineInner>, BridgeError> {
    let _rt_guard = global_runtime().enter();
    let path = PathBuf::from(&data_dir);
    validate_data_dir_path(&path)?;

    let store = LocalStore::open(&path).map_err(|e| match e {
        adsinkdns_core::Error::Io(io_err) => BridgeError::Storage(io_err.to_string()),
        other => BridgeError::from(other),
    })?;

    let identity = match store.load_or_create_identity() {
        Ok(id) => id,
        Err(_) => {
            let _ = fs::remove_file(path.join("identity.key"));
            store.load_or_create_identity()?
        }
    };

    let pk_hex = identity.public_key_hex();
    let dev_id = format!("dev_{}", &pk_hex[..12]);

    // Recover cleanly if JSON state files are corrupt (E2E-F10-T2-03 & E2E-F12-T2-02)
    let settings = match store.load_settings() {
        Ok(s) => s,
        Err(_) => {
            let default_settings = AppSettings {
                device_name: device_name.clone(),
                ..AppSettings::default()
            };
            let _ = store.save_settings(&default_settings);
            default_settings
        }
    };

    if store.load_trusted_peers().is_err() {
        let _ = store.save_trusted_peers(&[]);
    }

    let persisted_dns = match store.load_dns_rules() {
        Ok(r) => r,
        Err(_) => {
            let d = PersistedDnsRules::default();
            let _ = store.save_dns_rules(&d);
            d
        }
    };

    let persisted_fw = match store.load_firewall_rules() {
        Ok(r) => r,
        Err(_) => {
            let d = PersistedFirewallRules {
                block_screen_off_enabled: true,
                ..PersistedFirewallRules::default()
            };
            let _ = store.save_firewall_rules(&d);
            d
        }
    };

    let v02_cfg = match store.load_v02_config() {
        Ok(c) => c,
        Err(_) => {
            let d = PersistedV02Config::default();
            let _ = store.save_v02_config(&d);
            d
        }
    };

    let mut dns_engine = DnsFilterEngine::new();
    persisted_dns.apply_to_engine(&mut dns_engine);
    let catalog_ids: Vec<u16> = dns_engine
        .catalog_entries()
        .iter()
        .map(|entry| entry.id)
        .collect();
    for id in catalog_ids {
        let should_enable = v02_cfg.enabled_catalog_ids.contains(&id);
        let _ = dns_engine.toggle_catalog_entry(id, should_enable);
        if let Ok(Some(cached)) = store.load_cached_filter_domains(&format!("v2_catalog_{id}")) {
            let cached_vec: Vec<String> = cached.into_iter().collect();
            let _ = dns_engine.restore_catalog_cached_domains(id, &cached_vec);
        }
        if let Ok(Some(cached_exc)) =
            store.load_cached_filter_domains(&format!("v2_catalog_{id}_exc"))
        {
            let exc_vec: Vec<String> = cached_exc.into_iter().collect();
            let _ = dns_engine.restore_catalog_cached_exceptions(id, &exc_vec);
        }
    }
    for custom in &v02_cfg.custom_filter_urls {
        let cached_vec: Vec<String> = store
            .load_cached_filter_domains(&format!("v2_custom_{}", custom.url))
            .ok()
            .flatten()
            .map(|s| s.into_iter().collect())
            .unwrap_or_default();
        let _ = dns_engine.restore_custom_list_entry(
            &custom.url,
            custom.enabled,
            custom.rules_count,
            &cached_vec,
        );
        if let Ok(Some(cached_exc)) =
            store.load_cached_filter_domains(&format!("v2_custom_exc_{}", custom.url))
        {
            let exc_vec: Vec<String> = cached_exc.into_iter().collect();
            let _ = dns_engine.restore_custom_list_cached_exceptions(&custom.url, &exc_vec);
        }
    }
    for dom in &v02_cfg.custom_domains {
        let _ = dns_engine.restore_custom_domain_entry(dom, true);
    }

    let now = now_unix_secs();
    let mut fw_engine = FirewallPolicyEngine::new();
    persisted_fw.apply_to_engine(&mut fw_engine, now);

    let initial_theme = match settings.theme {
        ThemePreference::Dark => ThemeModePreference::Dark,
        ThemePreference::Light => ThemeModePreference::Light,
    };

    // Bind ephemeral P2P session listener on 127.0.0.1:0 for manual IP:port pairing & live handshakes
    let id_for_p2p = identity.clone();
    let p2p_listener = global_runtime()
        .spawn(async move { PeerSessionListener::bind("127.0.0.1:0", id_for_p2p).await })
        .await
        .map_err(|e| BridgeError::Network(format!("P2P listener bind join error: {e}")))?
        .map_err(BridgeError::from)?;
    let p2p_port = p2p_listener.local_addr().port();
    let (p2p_shutdown_tx, mut p2p_shutdown_rx) = watch::channel(false);

    global_runtime().spawn(async move {
        loop {
            tokio::select! {
                changed = p2p_shutdown_rx.changed() => {
                    if changed.is_err() || *p2p_shutdown_rx.borrow() {
                        break;
                    }
                }
                accept_res = p2p_listener.accept() => {
                    if accept_res.is_err() {
                        break;
                    }
                }
            }
        }
    });

    let mut default_apps = vec![
        ("com.browser.app".to_string(), "Navigateur Web".to_string()),
        ("com.sync.notes".to_string(), "Notes Locales".to_string()),
        ("com.video.stream".to_string(), "Flux Vidéo HD".to_string()),
        ("com.suspect.app".to_string(), "Suspect Tracker".to_string()),
    ];
    for app_id in fw_engine
        .isolated_apps()
        .into_iter()
        .chain(fw_engine.wifi_only_apps())
        .chain(fw_engine.temp_allowed_apps().into_iter().map(|(k, _)| k))
    {
        if !default_apps.iter().any(|(id, _)| id == &app_id) {
            let friendly = friendly_app_name(&app_id);
            default_apps.push((app_id, friendly));
        }
    }

    let strict_device_id = derive_strict_device_id(&identity.public_key_bytes());
    let mut admin_auth_mgr = AdminAuthManager::new();
    admin_auth_mgr.link_mode = if v02_cfg.user_link_mode.eq_ignore_ascii_case("managed") {
        AdminRoleLinkMode::Managed
    } else {
        AdminRoleLinkMode::Standalone
    };
    admin_auth_mgr.admin_group_pubkeys = v02_cfg.admin_group_pubkeys.clone();
    admin_auth_mgr.is_admin = v02_cfg.device_role.eq_ignore_ascii_case("admin");
    if admin_auth_mgr.is_admin {
        match store.load_admin_vault() {
            Ok(Some(_vault)) => {
                let unsealed = store
                    .load_admin_session()
                    .ok()
                    .flatten()
                    .is_some_and(|tok| {
                        admin_auth_mgr
                            .unseal_session_token(&tok, &identity, &strict_device_id)
                            .is_ok()
                    });
                admin_auth_mgr.is_locked = !unsealed;
            }
            Ok(None) => {}
            Err(_) => {
                // Fail closed if the encrypted Admin vault exists/fails to parse.
                admin_auth_mgr.is_locked = true;
            }
        }
    }

    let inner = Arc::new(EngineInner {
        dev_id: RwLock::new(dev_id.clone()),
        device_id: RwLock::new(strict_device_id),
        device_name: RwLock::new(
            if (settings.device_name.trim().is_empty() || settings.device_name == "AdSinkDNS")
                && !device_name.trim().is_empty()
            {
                device_name
            } else {
                settings.device_name.clone()
            },
        ),
        data_dir: path,
        dns_port,
        p2p_port,
        started_at_unix_secs: now,
        store,
        identity: RwLock::new(identity),
        is_shutdown: AtomicBool::new(false),
        status: RwLock::new(ProtectionStatus::Idle),
        kill_switch_armed: AtomicBool::new(settings.kill_switch_enabled),
        screen_off_cutoff: AtomicBool::new(persisted_fw.block_screen_off_enabled),
        lan_sync_enabled: AtomicBool::new(v02_cfg.lan_sync_enabled),
        auto_sync_enabled: AtomicBool::new(v02_cfg.auto_sync_enabled),
        sync_include_settings: AtomicBool::new(true),
        open_in_background: AtomicBool::new(v02_cfg.open_in_background),
        launch_at_startup: AtomicBool::new(v02_cfg.launch_at_startup),
        desired_shield_active: AtomicBool::new(
            v02_cfg
                .desired_shield_active
                .unwrap_or(settings.protection_enabled),
        ),
        android_notifications_enabled: AtomicBool::new(v02_cfg.android_notifications_enabled),
        device_role: RwLock::new(v02_cfg.device_role.clone()),
        admin_auth: RwLock::new(admin_auth_mgr),
        onboarding_completed: AtomicBool::new(v02_cfg.onboarding_completed),
        last_sync_at_unix: Mutex::new(v02_cfg.last_sync_at_unix),
        last_sync_peer_id: Mutex::new(v02_cfg.last_sync_peer_id.clone()),
        last_sync_peer_name: Mutex::new(v02_cfg.last_sync_peer_name.clone()),
        last_synced_config_hash: Mutex::new(v02_cfg.last_synced_config_hash.clone()),
        lan_discovery: Mutex::new(None),
        lan_peer_notify: Arc::new(Notify::new()),
        revoked_lan_peer_ids: Mutex::new(v02_cfg.revoked_lan_peer_ids.clone()),
        lan_tcp_shutdown_tx: Mutex::new(None),
        lan_tcp_port: Mutex::new(None),
        safesearch_enabled: Arc::new(AtomicBool::new(v02_cfg.safe_search_enabled)),
        extended_safesearch_enabled: Arc::new(AtomicBool::new(v02_cfg.extended_safesearch_enabled)),
        pause_until_unix_ms: AtomicU64::new(0),
        download_mbps_bits: AtomicU64::new(0.0f64.to_bits()),
        upload_mbps_bits: AtomicU64::new(0.0f64.to_bits()),
        theme: RwLock::new(initial_theme),
        dns_filter: Arc::new(RwLock::new(dns_engine)),
        dns_metrics: Arc::new(DnsServerMetrics::new()),
        firewall: RwLock::new(fw_engine),
        known_apps: RwLock::new(default_apps),
        pairing_sessions: Mutex::new(HashMap::new()),
        dns_shutdown_tx: Mutex::new(None),
        dns_task_handle: Mutex::new(None),
        dns53_shutdown_tx: Mutex::new(None),
        dns53_task_handle: Mutex::new(None),
        dns53_v6_shutdown_tx: Mutex::new(None),
        dns53_v6_task_handle: Mutex::new(None),
        dns53_active: AtomicBool::new(false),
        bound_dns_port: std::sync::atomic::AtomicU16::new(0),
        p2p_shutdown_tx: Mutex::new(Some(p2p_shutdown_tx)),
        state_subscribers: Mutex::new(Vec::new()),
        log_subscribers: Mutex::new(Vec::new()),
        progress_subscribers: Mutex::new(Vec::new()),
        message_subscribers: Mutex::new(Vec::new()),
        recent_messages: Mutex::new(Vec::new()),
        dropped_logs_count: Arc::new(AtomicU64::new(0)),
        #[cfg(test)]
        test_clock_override_ms: AtomicU64::new(0),
    });

    {
        let mut reg = engine_registry()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        reg.insert(dev_id, Arc::clone(&inner));
        reg.insert(format!("127.0.0.1:{p2p_port}"), Arc::clone(&inner));
    }

    if dns_port > 0 {
        spawn_background_filter_hydration(&inner);
    }
    let should_start_lan_sync =
        v02_cfg.onboarding_completed && (start_lan_sync || is_user_paired_to_admin(&inner));
    if should_start_lan_sync {
        if is_user_paired_to_admin(&inner) {
            inner.lan_sync_enabled.store(true, Ordering::Relaxed);
        }
        if inner.lan_sync_enabled.load(Ordering::Relaxed) {
            let _ = start_lan_sync_services(&inner, 15354);
        }
    }

    Ok(inner)
}

pub(super) fn spawn_background_filter_hydration(inner: &Arc<EngineInner>) {
    let eng_weak = Arc::downgrade(inner);
    global_runtime().spawn(async move {
        let Some(eng) = eng_weak.upgrade() else {
            return;
        };
        let (catalog_targets, custom_targets) = {
            let guard = eng
                .dns_filter
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let cat: Vec<(u16, String)> = guard
                .catalog_entries()
                .iter()
                .filter(|e| e.enabled && e.id >= 2 && e.rules_count == 0)
                .map(|e| (e.id, e.url.clone()))
                .collect();
            let cust: Vec<String> = guard
                .custom_lists()
                .iter()
                .filter(|l| l.enabled && l.rules_count == 0)
                .map(|l| l.url.clone())
                .collect();
            (cat, cust)
        };

        for (id, url) in catalog_targets {
            let Some(eng_now) = eng_weak.upgrade() else {
                return;
            };
            if eng_now.is_shutdown.load(Ordering::SeqCst) {
                return;
            }
            let fetch_res = tokio::task::spawn_blocking(move || {
                adsinkdns_core::dns::fetch_https_filter_text(&url)
            })
            .await;
            if let Ok(Ok(content)) = fetch_res {
                let parsed = {
                    let mut guard = eng_now
                        .dns_filter
                        .write()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    guard
                        .import_url_rules_returning_parsed(&id.to_string(), &content)
                        .ok()
                };
                if let Some((blocked_set, exc_set)) = parsed {
                    if !blocked_set.is_empty() {
                        let _ = eng_now
                            .store
                            .save_cached_filter_domains(&format!("v2_catalog_{id}"), &blocked_set);
                    }
                    if !exc_set.is_empty() {
                        let _ = eng_now
                            .store
                            .save_cached_filter_domains(&format!("v2_catalog_{id}_exc"), &exc_set);
                    }
                }
            }
        }

        for url in custom_targets {
            let Some(eng_now) = eng_weak.upgrade() else {
                return;
            };
            if eng_now.is_shutdown.load(Ordering::SeqCst) {
                return;
            }
            let url_clone = url.clone();
            let fetch_res = tokio::task::spawn_blocking(move || {
                adsinkdns_core::dns::fetch_https_filter_text(&url_clone)
            })
            .await;
            if let Ok(Ok(content)) = fetch_res {
                let parsed = {
                    let mut guard = eng_now
                        .dns_filter
                        .write()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    guard.import_url_rules_returning_parsed(&url, &content).ok()
                };
                if let Some((blocked_set, exc_set)) = parsed {
                    if !blocked_set.is_empty() {
                        let _ = eng_now
                            .store
                            .save_cached_filter_domains(&format!("v2_custom_{url}"), &blocked_set);
                        let _ = eng_now.persist_dns_rules();
                    }
                    if !exc_set.is_empty() {
                        let _ = eng_now
                            .store
                            .save_cached_filter_domains(&format!("v2_custom_exc_{url}"), &exc_set);
                    }
                }
            }
        }
    });
}

/// Detects private RFC 1918 default IPv4 gateway(s) to use as local split-horizon DNS
/// upstreams for LAN printers (`HP47CF6C`, `*.local`, `*.lan`, `in-addr.arpa`).
#[cfg(target_os = "windows")]
pub(super) fn detect_local_lan_dns_upstreams() -> Vec<SocketAddr> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let sys_root = std::env::var_os("SystemRoot")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"));
    let route_exe = sys_root.join("System32").join("route.exe");
    let Ok(output) = std::process::Command::new(route_exe)
        .args(["PRINT", "0.0.0.0"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let mut out = Vec::new();
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 3 && cols[0] == "0.0.0.0" && cols[1] == "0.0.0.0" {
            if let Ok(ip) = cols[2].parse::<Ipv4Addr>() {
                if ip.is_private() && !ip.is_loopback() && !ip.is_unspecified() {
                    let addr = SocketAddr::from((ip, 53));
                    if !out.contains(&addr) {
                        out.push(addr);
                    }
                }
            }
        }
    }
    out
}

#[cfg(not(target_os = "windows"))]
pub(super) fn detect_local_lan_dns_upstreams() -> Vec<SocketAddr> {
    Vec::new()
}

pub async fn start_protection_inner(
    inner: &Arc<EngineInner>,
) -> Result<EngineStateDto, BridgeError> {
    let _rt_guard = global_runtime().enter();
    inner.ensure_not_shutdown()?;

    {
        let mut st = inner
            .status
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if *st == ProtectionStatus::Active {
            drop(st);
            return Ok(inner.snapshot_state());
        }
        *st = ProtectionStatus::Connecting;
    }
    inner.broadcast_state();

    // Stop any previous DNS proxy task before binding
    if let Some(prev_tx) = inner
        .dns_shutdown_tx
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take()
    {
        let _ = prev_tx.send(true);
    }
    let prev_handle = inner
        .dns_task_handle
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take();
    if let Some(h) = prev_handle {
        let _ = h.await;
    }

    if let Some(prev53_tx) = inner
        .dns53_shutdown_tx
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take()
    {
        let _ = prev53_tx.send(true);
    }
    let prev53_handle = inner
        .dns53_task_handle
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take();
    if let Some(h53) = prev53_handle {
        let _ = h53.await;
    }
    if let Some(prev53_v6_tx) = inner
        .dns53_v6_shutdown_tx
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take()
    {
        let _ = prev53_v6_tx.send(true);
    }
    let prev53_v6_handle = inner
        .dns53_v6_task_handle
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take();
    if let Some(h53_v6) = prev53_v6_handle {
        let _ = h53_v6.await;
    }
    inner.dns53_active.store(false, Ordering::Relaxed);
    inner.bound_dns_port.store(0, Ordering::Relaxed);

    if inner.dns_port > 0 {
        let local_upstreams = detect_local_lan_dns_upstreams();
        let (dns_log_tx, mut dns_log_rx) = mpsc::channel::<DnsQueryLog>(LOSSY_LOG_CHANNEL_CAPACITY);
        let config = DnsProxyConfig::loopback_with_port(inner.dns_port)
            .with_local_upstreams(local_upstreams.clone())
            .with_live_safesearch_flags(
                Arc::clone(&inner.safesearch_enabled),
                Arc::clone(&inner.extended_safesearch_enabled),
            );
        let filter_clone = Arc::clone(&inner.dns_filter);
        let dropped_clone = Arc::clone(&inner.dropped_logs_count);
        let metrics_clone = Arc::clone(&inner.dns_metrics);
        let server_res = global_runtime()
            .spawn(async move {
                DnsProxyServer::bind_with_metrics(
                    config,
                    filter_clone,
                    dns_log_tx,
                    dropped_clone,
                    metrics_clone,
                )
                .await
            })
            .await
            .map_err(|e| BridgeError::Network(format!("DNS proxy bind join error: {e}")))?;

        let server = match server_res {
            Ok(srv) => srv,
            Err(err) => {
                {
                    let mut st = inner
                        .status
                        .write()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    *st = ProtectionStatus::Error;
                }
                inner.broadcast_state();
                return Err(BridgeError::from(err));
            }
        };
        inner
            .bound_dns_port
            .store(inner.dns_port, Ordering::Relaxed);

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        *inner
            .dns_shutdown_tx
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(shutdown_tx);

        // Best-effort secondary listener on standard DNS port 127.0.0.1:53 & [::1]:53 (for Windows/Desktop OS DNS)
        if inner.dns_port != 53 {
            let (dns53_log_tx, mut dns53_log_rx) =
                mpsc::channel::<DnsQueryLog>(LOSSY_LOG_CHANNEL_CAPACITY);
            let cfg53 = DnsProxyConfig::loopback_with_port(53)
                .with_local_upstreams(local_upstreams.clone())
                .with_live_safesearch_flags(
                    Arc::clone(&inner.safesearch_enabled),
                    Arc::clone(&inner.extended_safesearch_enabled),
                );
            let filter53 = Arc::clone(&inner.dns_filter);
            let dropped53 = Arc::clone(&inner.dropped_logs_count);
            let metrics53 = Arc::clone(&inner.dns_metrics);
            if let Ok(Ok(srv53)) = global_runtime()
                .spawn(async move {
                    DnsProxyServer::bind_with_metrics(
                        cfg53,
                        filter53,
                        dns53_log_tx,
                        dropped53,
                        metrics53,
                    )
                    .await
                })
                .await
            {
                inner.dns53_active.store(true, Ordering::Relaxed);
                let (sh53_tx, sh53_rx) = watch::channel(false);
                *inner
                    .dns53_shutdown_tx
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(sh53_tx);
                let handle53 = global_runtime().spawn(async move {
                    let _ = srv53.run_until(sh53_rx).await;
                });
                *inner
                    .dns53_task_handle
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(handle53);
                global_runtime().spawn(async move { while dns53_log_rx.recv().await.is_some() {} });
            }

            let (dns53_v6_log_tx, mut dns53_v6_log_rx) =
                mpsc::channel::<DnsQueryLog>(LOSSY_LOG_CHANNEL_CAPACITY);
            let v6_addr = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 53));
            let mut cfg53_v6 = DnsProxyConfig::loopback_with_port(53)
                .with_local_upstreams(local_upstreams)
                .with_live_safesearch_flags(
                    Arc::clone(&inner.safesearch_enabled),
                    Arc::clone(&inner.extended_safesearch_enabled),
                );
            cfg53_v6.udp_bind = v6_addr;
            cfg53_v6.tcp_bind = v6_addr;
            let filter53_v6 = Arc::clone(&inner.dns_filter);
            let dropped53_v6 = Arc::clone(&inner.dropped_logs_count);
            let metrics53_v6 = Arc::clone(&inner.dns_metrics);
            if let Ok(Ok(srv53_v6)) = global_runtime()
                .spawn(async move {
                    DnsProxyServer::bind_with_metrics(
                        cfg53_v6,
                        filter53_v6,
                        dns53_v6_log_tx,
                        dropped53_v6,
                        metrics53_v6,
                    )
                    .await
                })
                .await
            {
                let (sh53_v6_tx, sh53_v6_rx) = watch::channel(false);
                *inner
                    .dns53_v6_shutdown_tx
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(sh53_v6_tx);
                let handle53_v6 = global_runtime().spawn(async move {
                    let _ = srv53_v6.run_until(sh53_v6_rx).await;
                });
                *inner
                    .dns53_v6_task_handle
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(handle53_v6);
                global_runtime()
                    .spawn(async move { while dns53_v6_log_rx.recv().await.is_some() {} });
            }
        }

        let engine_weak = Arc::downgrade(inner);
        global_runtime().spawn(async move {
            while let Some(qlog) = dns_log_rx.recv().await {
                let Some(eng) = engine_weak.upgrade() else {
                    break;
                };
                let action = if qlog.blocked {
                    "Block".to_string()
                } else if qlog.safesearch_rewritten {
                    "SafeSearch".to_string()
                } else {
                    "Allow".to_string()
                };
                let reason = if qlog.blocked {
                    "Bloqué : règle DNS".to_string()
                } else if qlog.safesearch_rewritten {
                    format!("SafeSearch ({})", qlog.reason)
                } else {
                    "Autorisé (100% local)".to_string()
                };
                let dest_ip = qlog.resolved_ip.unwrap_or_else(|| "127.0.0.1".to_string());
                eng.emit_log_event(NetworkLogEventDto {
                    timestamp_ms: qlog.timestamp_ms,
                    app_id: "dns.local.proxy".to_string(),
                    domain: qlog.domain,
                    dest_ip,
                    action,
                    reason,
                    dropped_count: eng.dropped_logs_count.load(Ordering::Relaxed),
                });
            }
        });

        let dns_handle = global_runtime().spawn(async move {
            let _ = server.run_until(shutdown_rx).await;
        });
        *inner
            .dns_task_handle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(dns_handle);
    }

    inner.pause_until_unix_ms.store(0, Ordering::Relaxed);
    {
        let mut st = inner
            .status
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *st = ProtectionStatus::Active;
    }
    inner.desired_shield_active.store(true, Ordering::Relaxed);
    let _ = inner.persist_settings();
    let _ = inner.persist_dns_rules();
    inner.broadcast_state();
    Ok(inner.snapshot_state())
}

pub async fn stop_protection_inner(
    inner: &Arc<EngineInner>,
) -> Result<EngineStateDto, BridgeError> {
    inner.ensure_not_shutdown()?;
    if let Some(tx) = inner
        .dns_shutdown_tx
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take()
    {
        let _ = tx.send(true);
    }
    let handle = inner
        .dns_task_handle
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take();
    if let Some(h) = handle {
        let _ = h.await;
    }
    if let Some(tx53) = inner
        .dns53_shutdown_tx
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take()
    {
        let _ = tx53.send(true);
    }
    let handle53 = inner
        .dns53_task_handle
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take();
    if let Some(h53) = handle53 {
        let _ = h53.await;
    }
    if let Some(tx53_v6) = inner
        .dns53_v6_shutdown_tx
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take()
    {
        let _ = tx53_v6.send(true);
    }
    let handle53_v6 = inner
        .dns53_v6_task_handle
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take();
    if let Some(h53_v6) = handle53_v6 {
        let _ = h53_v6.await;
    }
    inner.dns53_active.store(false, Ordering::Relaxed);
    inner.bound_dns_port.store(0, Ordering::Relaxed);
    inner.pause_until_unix_ms.store(0, Ordering::Relaxed);
    {
        let mut st = inner
            .status
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *st = ProtectionStatus::Idle;
    }
    inner.desired_shield_active.store(false, Ordering::Relaxed);
    let _ = inner.persist_settings();
    let _ = inner.persist_dns_rules();
    inner.broadcast_state();
    Ok(inner.snapshot_state())
}

pub async fn pause_protection_millis_inner(
    inner: &Arc<EngineInner>,
    millis: u64,
) -> Result<EngineStateDto, BridgeError> {
    inner.ensure_not_shutdown()?;
    let duration_ms = millis.max(50);
    let until_ms = inner.current_unix_ms().saturating_add(duration_ms);
    inner.pause_until_unix_ms.store(until_ms, Ordering::Relaxed);
    {
        let mut st = inner
            .status
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *st = ProtectionStatus::Paused;
    }
    inner.broadcast_state();

    let weak = Arc::downgrade(inner);
    global_runtime().spawn(async move {
        tokio::time::sleep(Duration::from_millis(duration_ms)).await;
        if let Some(eng) = weak.upgrade() {
            if eng.is_shutdown.load(Ordering::SeqCst) {
                return;
            }
            let current_until = eng.pause_until_unix_ms.load(Ordering::Relaxed);
            if current_until == until_ms {
                eng.pause_until_unix_ms.store(0, Ordering::Relaxed);
                let mut st = eng
                    .status
                    .write()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if *st == ProtectionStatus::Paused {
                    *st = ProtectionStatus::Active;
                    drop(st);
                    eng.broadcast_state();
                }
            }
        }
    });

    Ok(inner.snapshot_state())
}

pub async fn resume_protection_inner(
    inner: &Arc<EngineInner>,
) -> Result<EngineStateDto, BridgeError> {
    inner.ensure_not_shutdown()?;
    inner.pause_until_unix_ms.store(0, Ordering::Relaxed);
    let has_dns = inner
        .dns_shutdown_tx
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .is_some();
    if !has_dns && inner.dns_port > 0 {
        return start_protection_inner(inner).await;
    }
    {
        let mut st = inner
            .status
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *st = ProtectionStatus::Active;
    }
    inner.broadcast_state();
    Ok(inner.snapshot_state())
}

pub async fn shutdown_inner(inner: &Arc<EngineInner>) -> Result<(), BridgeError> {
    if inner.is_shutdown.swap(true, Ordering::SeqCst) {
        return Ok(());
    }
    if let Some(tx) = inner
        .dns_shutdown_tx
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take()
    {
        let _ = tx.send(true);
    }
    let dns_handle = inner
        .dns_task_handle
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take();
    if let Some(h) = dns_handle {
        let _ = h.await;
    }
    if let Some(tx) = inner
        .dns53_shutdown_tx
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take()
    {
        let _ = tx.send(true);
    }
    let dns53_handle = inner
        .dns53_task_handle
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take();
    if let Some(h) = dns53_handle {
        let _ = h.await;
    }
    if let Some(tx) = inner
        .dns53_v6_shutdown_tx
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take()
    {
        let _ = tx.send(true);
    }
    let dns53_v6_handle = inner
        .dns53_v6_task_handle
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take();
    if let Some(h) = dns53_v6_handle {
        let _ = h.await;
    }
    dashboard_and_sync::stop_lan_sync_services(inner);
    if let Some(tx) = inner
        .p2p_shutdown_tx
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take()
    {
        let _ = tx.send(true);
    }
    {
        let mut st = inner
            .status
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *st = ProtectionStatus::Idle;
    }
    inner
        .state_subscribers
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clear();
    inner
        .log_subscribers
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clear();
    inner
        .progress_subscribers
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clear();
    inner
        .message_subscribers
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clear();

    {
        let mut reg = engine_registry()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        reg.remove(&inner.dev_id_str());
        reg.remove(&format!("127.0.0.1:{}", inner.p2p_port));
    }

    // Yield briefly so detached UDP/TCP listeners release their sockets cleanly
    tokio::time::sleep(Duration::from_millis(15)).await;
    Ok(())
}

mod dashboard_and_sync;
mod dns_and_firewall;
mod pairing_and_transfer;
mod settings_and_admin;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod v031_wave1_tdd_tests;

pub use dashboard_and_sync::{
    add_custom_filter_or_rule_inner, config_sync_apply_inner, config_sync_export_inner,
    config_sync_inspect_inner, dns_lookup_test_inner, get_dashboard_state_inner,
    list_lan_peers_inner, remove_custom_filter_or_rule_inner, send_config_to_lan_peer_inner,
    set_lan_sync_enabled_inner, set_safesearch_enabled_inner, start_lan_sync_services,
    stop_lan_sync_services, sync_if_needed_inner, toggle_custom_filter_or_rule_inner,
    toggle_filter_list_inner, wait_lan_peers_changed_inner,
};
pub use dns_and_firewall::{
    add_dns_allow_rule_inner, add_dns_block_rule_inner, assert_app_allowed_inner,
    get_theme_preference_inner, grant_temp_allow_inner, isolate_app_inner,
    list_app_firewall_rules_inner, list_dns_allow_rules_inner, list_dns_block_rules_inner,
    remove_dns_allow_rule_inner, remove_dns_block_rule_inner, revoke_temp_allow_inner,
    set_kill_switch_inner, set_network_type_inner, set_screen_off_cutoff_inner,
    set_screen_state_inner, set_theme_preference_inner, set_wifi_only_inner,
    subscribe_engine_state_inner, subscribe_network_logs_inner, subscribe_peer_messages_inner,
    subscribe_transfer_progress_inner, test_dns_and_firewall_inner, unisolate_app_inner,
};
pub use pairing_and_transfer::{
    confirm_sas_inner, connect_peer_manual_inner, create_qr_payload_inner,
    decode_qr_image_bytes_inner, decode_qr_rgba_inner, import_qr_payload_inner,
    inject_simulated_chunk_corruption_inner, list_trusted_peers_inner,
    pack_air_gapped_capsule_inner, pause_transfer_inner, prepare_transfer_manifest_inner,
    remove_trusted_peer_inner, respond_transfer_inner, resume_transfer_inner,
    send_ephemeral_message_inner, send_file_inner, submit_manual_sas_inner,
    unpack_air_gapped_capsule_inner,
};
pub use settings_and_admin::{
    approve_admin_elevation_2fa_inner, clear_revoked_lan_peers_inner,
    complete_admin_elevation_2fa_inner, create_admin_elevation_request_inner,
    join_as_managed_user_inner, lock_admin_inner, reset_app_state_inner, revoke_lan_peer_inner,
    set_admin_remember_unlock_inner, set_android_notifications_enabled_inner,
    set_auto_sync_enabled_inner, set_device_name_inner, set_device_role_inner,
    set_extended_safesearch_enabled_inner, set_launch_at_startup_inner,
    set_onboarding_completed_inner, set_open_in_background_inner, setup_admin_account_inner,
    unlock_admin_inner,
};
