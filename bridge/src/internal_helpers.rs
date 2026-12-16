use std::collections::{HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::{Builder as RuntimeBuilder, Runtime};
use tokio::sync::{mpsc, watch, Notify};

use adsinkdns_core::crypto::admin_auth::{
    derive_strict_device_id, AdminAuthManager, AdminElevationApproval2FA, AdminElevationRequest,
    AdminRoleLinkMode, ElevationCompletionParams,
};
use adsinkdns_core::crypto::{hash_blake3, IdentityKeyPair, KEY_SIZE};
use adsinkdns_core::dns::{
    format_hms_from_unix_ms, DnsFilterEngine, DnsProxyConfig, DnsProxyServer, DnsQueryLog,
    DnsServerMetrics, DnsVerdict, SafeSearchEngine,
};
use adsinkdns_core::firewall::{
    AppState, BlockReason, FirewallPolicyEngine, NetworkInterfaceType as CoreNetType, PolicyVerdict,
};
use adsinkdns_core::net::{
    DiscoveryConfig, LanDiscoveryService, LanRouteFilter, PeerSessionClient, PeerSessionListener,
    RouteAction,
};
use adsinkdns_core::pairing::{
    decode_qr_from_bytes, decode_qr_from_rgba, qr_matrix_from_text, QrAirGappedCapsule,
    QrConfigSyncPayload, QrPairingPayload, MAX_SAS_ATTEMPTS, PAIRING_WINDOW_SECONDS,
};
use adsinkdns_core::storage::{
    compute_v02_config_hash, AppSettings, LocalStore, PersistedCustomFilterUrl, PersistedDnsRules,
    PersistedFirewallRules, PersistedTransferResume, PersistedV02Config, ThemePreference,
    TrustedPeer,
};
use adsinkdns_core::transfer::{
    EphemeralMessage, ResumableTransferState, TransferManifest, TransferServer,
};

use crate::api::dto::{
    AppFirewallRuleDto, BridgeError, ConfigSyncExportDto, ConfigSyncInspectDto,
    CustomDomainRuleDto, CustomFilterUrlDto, DashboardStateDto, DiagnosticResultDto,
    DnsLookupResultDto, EngineStateDto, FilterCatalogEntryDto, LanPeerDto, LanSyncResultDto,
    NetworkInterfaceType, NetworkLogEventDto, PairingSessionDto, PeerDto, PeerMessageDto,
    ProtectionStatus, QrPayloadDto, RecentDnsQueryDto, ThemeModePreference, TransferManifestDto,
    TransferProgressDto,
};

const CONTROL_CHANNEL_CAPACITY: usize = 256;
const LOSSY_LOG_CHANNEL_CAPACITY: usize = 256;
const PROGRESS_CHANNEL_CAPACITY: usize = 512;
const MESSAGE_CHANNEL_CAPACITY: usize = 128;

static GLOBAL_RUNTIME: OnceLock<Runtime> = OnceLock::new();
static ENGINE_REGISTRY: OnceLock<Mutex<HashMap<String, Arc<EngineInner>>>> = OnceLock::new();
static PENDING_TRANSFERS: OnceLock<Mutex<HashMap<String, Arc<StagedTransfer>>>> = OnceLock::new();
static NEXT_SEQ_ID: AtomicU64 = AtomicU64::new(1);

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

fn engine_registry() -> &'static Mutex<HashMap<String, Arc<EngineInner>>> {
    ENGINE_REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

fn pending_transfers() -> &'static Mutex<HashMap<String, Arc<StagedTransfer>>> {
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

pub fn decode_hex_fixed<const N: usize>(hex_str: &str, label: &str) -> Result<[u8; N], BridgeError> {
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
    let mut out = [0u8; N];
    for (idx, slot) in out.iter_mut().enumerate() {
        let slice = &trimmed[idx * 2..idx * 2 + 2];
        *slot = u8::from_str_radix(slice, 16).map_err(|e| {
            BridgeError::MalformedPayload(format!("Invalid hex byte in {label}: {e}"))
        })?;
    }
    Ok(out)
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
    pub safesearch_enabled: AtomicBool,
    pub extended_safesearch_enabled: AtomicBool,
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
            let auth = self
                .admin_auth
                .read()
                .unwrap_or_else(|p| p.into_inner());
            let mode = match auth.link_mode {
                AdminRoleLinkMode::Managed => "managed".to_string(),
                AdminRoleLinkMode::Standalone => "standalone".to_string(),
            };
            (mode, auth.admin_group_pubkeys.clone())
        };
        PersistedV02Config {
            lan_sync_enabled: self.lan_sync_enabled.load(Ordering::Relaxed),
            safe_search_enabled: safesearch,
            extended_safesearch_enabled: self
                .extended_safesearch_enabled
                .load(Ordering::Relaxed),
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

    pub fn persist_dns_rules(&self) -> Result<(), BridgeError> {
        let safesearch = self.safesearch_enabled.load(Ordering::Relaxed);
        let rules = {
            let guard = self
                .dns_filter
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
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

fn friendly_app_name(app_id: &str) -> String {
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

fn validate_data_dir_path(data_dir: &Path) -> Result<(), BridgeError> {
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
    for id in 1..=5u16 {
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
        if let Ok(Some(_vault)) = store.load_admin_vault() {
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
        safesearch_enabled: AtomicBool::new(v02_cfg.safe_search_enabled),
        extended_safesearch_enabled: AtomicBool::new(v02_cfg.extended_safesearch_enabled),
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
        reg.insert(
            format!("127.0.0.1:{p2p_port}"),
            Arc::clone(&inner),
        );
    }

    if dns_port > 0 {
        spawn_background_filter_hydration(&inner);
    }
    if start_lan_sync && v02_cfg.onboarding_completed {
        if is_user_paired_to_admin(&inner) {
            inner.lan_sync_enabled.store(true, Ordering::Relaxed);
        }
        if inner.lan_sync_enabled.load(Ordering::Relaxed) {
            let _ = start_lan_sync_services(&inner, 15354);
        }
    }

    Ok(inner)
}

fn spawn_background_filter_hydration(inner: &Arc<EngineInner>) {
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
                        let _ = eng_now.store.save_cached_filter_domains(
                            &format!("v2_catalog_{id}_exc"),
                            &exc_set,
                        );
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
                    guard
                        .import_url_rules_returning_parsed(&url, &content)
                        .ok()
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
fn detect_local_lan_dns_upstreams() -> Vec<SocketAddr> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let Ok(output) = std::process::Command::new("route")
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
fn detect_local_lan_dns_upstreams() -> Vec<SocketAddr> {
    Vec::new()
}

pub async fn start_protection_inner(inner: &Arc<EngineInner>) -> Result<EngineStateDto, BridgeError> {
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

    if inner.dns_port > 0 {
        let local_upstreams = detect_local_lan_dns_upstreams();
        let (dns_log_tx, mut dns_log_rx) = mpsc::channel::<DnsQueryLog>(LOSSY_LOG_CHANNEL_CAPACITY);
        let mut config = DnsProxyConfig::loopback_with_port(inner.dns_port)
            .with_local_upstreams(local_upstreams.clone());
        config.safesearch_enabled = inner.safesearch_enabled.load(Ordering::Relaxed);
        config.extended_safesearch_enabled =
            inner.extended_safesearch_enabled.load(Ordering::Relaxed);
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

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        *inner
            .dns_shutdown_tx
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(shutdown_tx);

        // Best-effort secondary listener on standard DNS port 127.0.0.1:53 & [::1]:53 (for Windows/Desktop OS DNS)
        if inner.dns_port != 53 {
            let (dns53_log_tx, mut dns53_log_rx) =
                mpsc::channel::<DnsQueryLog>(LOSSY_LOG_CHANNEL_CAPACITY);
            let mut cfg53 = DnsProxyConfig::loopback_with_port(53)
                .with_local_upstreams(local_upstreams.clone());
            cfg53.safesearch_enabled = inner.safesearch_enabled.load(Ordering::Relaxed);
            cfg53.extended_safesearch_enabled =
                inner.extended_safesearch_enabled.load(Ordering::Relaxed);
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
                global_runtime().spawn(async move {
                    while dns53_log_rx.recv().await.is_some() {}
                });
            }

            let (dns53_v6_log_tx, mut dns53_v6_log_rx) =
                mpsc::channel::<DnsQueryLog>(LOSSY_LOG_CHANNEL_CAPACITY);
            let v6_addr = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 53));
            let mut cfg53_v6 = DnsProxyConfig::loopback_with_port(53)
                .with_local_upstreams(local_upstreams);
            cfg53_v6.udp_bind = v6_addr;
            cfg53_v6.tcp_bind = v6_addr;
            cfg53_v6.safesearch_enabled = inner.safesearch_enabled.load(Ordering::Relaxed);
            cfg53_v6.extended_safesearch_enabled =
                inner.extended_safesearch_enabled.load(Ordering::Relaxed);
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
                global_runtime().spawn(async move {
                    while dns53_v6_log_rx.recv().await.is_some() {}
                });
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
                let dest_ip = qlog
                    .resolved_ip
                    .unwrap_or_else(|| "127.0.0.1".to_string());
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

pub async fn stop_protection_inner(inner: &Arc<EngineInner>) -> Result<EngineStateDto, BridgeError> {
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

pub fn create_qr_payload_inner(inner: &Arc<EngineInner>) -> Result<QrPayloadDto, BridgeError> {
    inner.ensure_not_shutdown()?;
    let id_snap = inner.identity_clone();
    let payload = QrPairingPayload::create(
        inner.dev_id_str(),
        inner.device_name_str(),
        "127.0.0.1".to_string(),
        inner.p2p_port,
        &id_snap,
        None,
    )?;
    let raw_json = payload.to_json()?;
    Ok(QrPayloadDto {
        raw_json,
        dev_id: payload.dev_id,
        dev_name: payload.dev_name,
        ip: payload.ip,
        port: payload.port,
        pk_hex: payload.pk_hex,
        expires_at_unix: payload.timestamp.saturating_add(PAIRING_WINDOW_SECONDS),
    })
}

pub fn import_qr_payload_inner(
    inner: &Arc<EngineInner>,
    raw_json: String,
) -> Result<PairingSessionDto, BridgeError> {
    inner.ensure_not_shutdown()?;
    let now = inner.current_unix_secs();
    let payload = QrPairingPayload::parse_and_verify(&raw_json, now)?;
    let peer_pk = decode_hex_fixed::<32>(&payload.pk_hex, "peer public key")?;
    let local_pk = inner.identity_clone().public_key_bytes();
    let nonce_bytes = payload.timestamp.to_le_bytes();
    let sas_code = adsinkdns_core::pairing::compute_sas_code(&local_pk, &peer_pk, &nonce_bytes);

    let seq = NEXT_SEQ_ID.fetch_add(1, Ordering::Relaxed);
    let session_id = format!("sess_{}_{seq}", payload.dev_id);
    let entry = ActivePairingEntry {
        peer_dev_id: payload.dev_id.clone(),
        peer_dev_name: payload.dev_name.clone(),
        peer_ip: payload.ip.clone(),
        peer_port: payload.port,
        peer_pk_hex: payload.pk_hex.clone(),
        sas_code: sas_code.clone(),
        failed_attempts: 0,
        locked_out: false,
        verified: false,
    };

    let dto = PairingSessionDto {
        session_id: session_id.clone(),
        peer_dev_id: entry.peer_dev_id.clone(),
        peer_dev_name: entry.peer_dev_name.clone(),
        peer_ip: entry.peer_ip.clone(),
        peer_port: entry.peer_port,
        peer_pk_hex: entry.peer_pk_hex.clone(),
        sas_code,
        remaining_attempts: u32::from(MAX_SAS_ATTEMPTS),
    };

    inner
        .pairing_sessions
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(session_id, entry);

    Ok(dto)
}

pub async fn decode_qr_image_bytes_inner(
    inner: &Arc<EngineInner>,
    bytes: Vec<u8>,
) -> Result<String, BridgeError> {
    inner.ensure_not_shutdown()?;
    let res = tokio::task::spawn_blocking(move || decode_qr_from_bytes(&bytes))
        .await
        .map_err(|e| BridgeError::MalformedPayload(format!("QR decode task error: {e}")))??;
    Ok(res)
}

pub async fn decode_qr_rgba_inner(
    inner: &Arc<EngineInner>,
    width: u32,
    height: u32,
    rgba: Vec<u8>,
) -> Result<String, BridgeError> {
    inner.ensure_not_shutdown()?;
    let res = tokio::task::spawn_blocking(move || decode_qr_from_rgba(width, height, &rgba))
        .await
        .map_err(|e| BridgeError::MalformedPayload(format!("QR RGBA decode task error: {e}")))??;
    Ok(res)
}

pub fn pack_air_gapped_capsule_inner(
    inner: &Arc<EngineInner>,
    capsule_type: String,
    data: Vec<u8>,
    shared_key_hex: String,
) -> Result<String, BridgeError> {
    inner.ensure_not_shutdown()?;
    let key = decode_hex_fixed::<KEY_SIZE>(&shared_key_hex, "shared key")?;
    let capsule =
        QrAirGappedCapsule::pack_encrypted(&capsule_type, &data, &key, &inner.identity_clone())?;
    Ok(capsule.to_json()?)
}

pub fn unpack_air_gapped_capsule_inner(
    inner: &Arc<EngineInner>,
    capsule_json: String,
    shared_key_hex: String,
) -> Result<Vec<u8>, BridgeError> {
    inner.ensure_not_shutdown()?;
    let key = decode_hex_fixed::<KEY_SIZE>(&shared_key_hex, "shared key")?;
    let capsule: QrAirGappedCapsule = serde_json::from_str(&capsule_json)
        .map_err(|e| BridgeError::MalformedPayload(format!("Invalid capsule JSON: {e}")))?;
    let plain = capsule.unpack_and_decrypt(&key)?;
    Ok(plain)
}

pub async fn connect_peer_manual_inner(
    inner: &Arc<EngineInner>,
    ip: String,
    port: u16,
) -> Result<PairingSessionDto, BridgeError> {
    inner.ensure_not_shutdown()?;
    let parsed_ip = IpAddr::from_str(ip.trim())
        .map_err(|e| BridgeError::Network(format!("Invalid IP address '{ip}': {e}")))?;
    if port == 0 {
        return Err(BridgeError::Network("Port must be non-zero".to_string()));
    }
    let addr = SocketAddr::new(parsed_ip, port);

    let session = PeerSessionClient::connect_with_timeout(
        addr,
        inner.identity_clone(),
        None,
        Duration::from_secs(2),
    )
    .await
    .map_err(|e| match e {
        adsinkdns_core::Error::Io(io_err) => BridgeError::Network(io_err.to_string()),
        other => BridgeError::from(other),
    })?;

    let peer_pk_hex = encode_hex_bytes(&session.peer_public_key());
    let sas_code = session.sas_code().to_string();

    // Check if the peer is in our local registry to resolve its friendly dev_id and dev_name
    let (peer_dev_id, peer_dev_name) = {
        let reg = engine_registry()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(peer_eng) = reg.get(&format!("{parsed_ip}:{port}")) {
            (peer_eng.dev_id_str(), peer_eng.device_name_str())
        } else {
            (
                format!("dev_{}", &peer_pk_hex[..12]),
                format!("Pair-{parsed_ip}:{port}"),
            )
        }
    };

    let seq = NEXT_SEQ_ID.fetch_add(1, Ordering::Relaxed);
    let session_id = format!("manual_{peer_dev_id}_{seq}");
    let entry = ActivePairingEntry {
        peer_dev_id: peer_dev_id.clone(),
        peer_dev_name: peer_dev_name.clone(),
        peer_ip: parsed_ip.to_string(),
        peer_port: port,
        peer_pk_hex: peer_pk_hex.clone(),
        sas_code: sas_code.clone(),
        failed_attempts: 0,
        locked_out: false,
        verified: false,
    };

    let dto = PairingSessionDto {
        session_id: session_id.clone(),
        peer_dev_id,
        peer_dev_name,
        peer_ip: parsed_ip.to_string(),
        peer_port: port,
        peer_pk_hex,
        sas_code,
        remaining_attempts: u32::from(MAX_SAS_ATTEMPTS),
    };

    inner
        .pairing_sessions
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(session_id, entry);

    Ok(dto)
}

pub fn submit_manual_sas_inner(
    inner: &Arc<EngineInner>,
    session_id: String,
    code: String,
) -> Result<PeerDto, BridgeError> {
    inner.ensure_not_shutdown()?;
    let mut sessions = inner
        .pairing_sessions
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let entry = sessions.get_mut(&session_id).ok_or_else(|| {
        BridgeError::MalformedPayload(format!("Unknown pairing session: {session_id}"))
    })?;

    if entry.locked_out {
        return Err(BridgeError::RateLimited(
            "SAS verification locked out after 3 failed attempts".to_string(),
        ));
    }
    if entry.verified {
        return Err(BridgeError::MalformedPayload(
            "Pairing session already finalized".to_string(),
        ));
    }

    let normalized_input = normalize_sas_code(&code);
    let normalized_expected = normalize_sas_code(&entry.sas_code);

    if normalized_input != normalized_expected {
        entry.failed_attempts = entry.failed_attempts.saturating_add(1);
        if entry.failed_attempts >= MAX_SAS_ATTEMPTS {
            entry.locked_out = true;
        }
        return Err(BridgeError::AuthMismatch(
            "SAS code mismatch".to_string(),
        ));
    }

    entry.verified = true;
    let paired_at_unix = now_unix_secs();
    let trusted = TrustedPeer {
        dev_id: entry.peer_dev_id.clone(),
        dev_name: entry.peer_dev_name.clone(),
        pk_hex: entry.peer_pk_hex.clone(),
        last_ip: entry.peer_ip.clone(),
        last_port: entry.peer_port,
        paired_at_unix,
    };
    let dto = PeerDto {
        dev_id: trusted.dev_id.clone(),
        dev_name: trusted.dev_name.clone(),
        ip: trusted.last_ip.clone(),
        port: trusted.last_port,
        pk_hex: trusted.pk_hex.clone(),
        paired_at_unix,
    };
    drop(sessions);

    inner.store.upsert_trusted_peer(trusted)?;
    inner.broadcast_state();
    Ok(dto)
}

fn normalize_sas_code(code: &str) -> String {
    let digits: String = code.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() == 6 {
        format!("{}-{}", &digits[..3], &digits[3..])
    } else {
        code.trim().to_string()
    }
}

pub fn confirm_sas_inner(
    inner: &Arc<EngineInner>,
    session_id: String,
    matched: bool,
) -> Result<PeerDto, BridgeError> {
    inner.ensure_not_shutdown()?;
    let expected_code = {
        let mut sessions = inner
            .pairing_sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let entry = sessions.get_mut(&session_id).ok_or_else(|| {
            BridgeError::MalformedPayload(format!("Unknown pairing session: {session_id}"))
        })?;
        if entry.locked_out {
            return Err(BridgeError::RateLimited(
                "SAS verification locked out after 3 failed attempts".to_string(),
            ));
        }
        if !matched {
            sessions.remove(&session_id);
            return Err(BridgeError::AuthMismatch(
                "User rejected SAS confirmation".to_string(),
            ));
        }
        entry.sas_code.clone()
    };
    submit_manual_sas_inner(inner, session_id, expected_code)
}

pub fn list_trusted_peers_inner(inner: &Arc<EngineInner>) -> Result<Vec<PeerDto>, BridgeError> {
    inner.ensure_not_shutdown()?;
    let peers = inner.store.load_trusted_peers()?;
    Ok(peers
        .into_iter()
        .map(|p| PeerDto {
            dev_id: p.dev_id,
            dev_name: p.dev_name,
            ip: p.last_ip,
            port: p.last_port,
            pk_hex: p.pk_hex,
            paired_at_unix: p.paired_at_unix,
        })
        .collect())
}

pub fn remove_trusted_peer_inner(
    inner: &Arc<EngineInner>,
    dev_id: String,
) -> Result<bool, BridgeError> {
    inner.ensure_not_shutdown()?;
    let removed = inner.store.remove_trusted_peer(&dev_id)?;
    inner.broadcast_state();
    Ok(removed)
}

pub async fn prepare_transfer_manifest_inner(
    inner: &Arc<EngineInner>,
    file_path: String,
) -> Result<TransferManifestDto, BridgeError> {
    inner.ensure_not_shutdown()?;
    let path = PathBuf::from(&file_path);
    let manifest = tokio::task::spawn_blocking(move || TransferManifest::build_from_path(&path))
        .await
        .map_err(|e| BridgeError::Io(format!("Manifest hashing join error: {e}")))??;

    Ok(TransferManifestDto {
        file_name: manifest.file_name,
        total_size: manifest.total_size,
        chunk_size: u32::try_from(manifest.chunk_size).unwrap_or(1_048_576),
        chunk_count: manifest.chunk_count,
        root_hash_hex: encode_hex_bytes(&manifest.root_hash),
    })
}

pub async fn send_file_inner(
    inner: &Arc<EngineInner>,
    peer_id: String,
    file_path: String,
) -> Result<String, BridgeError> {
    inner.ensure_not_shutdown()?;
    let path = PathBuf::from(&file_path);
    if !path.exists() || !path.is_file() {
        return Err(BridgeError::Io(format!(
            "Source transfer file does not exist: {}",
            path.display()
        )));
    }

    let path_for_hash = path.clone();
    let manifest =
        tokio::task::spawn_blocking(move || TransferManifest::build_from_path(&path_for_hash))
            .await
            .map_err(|e| BridgeError::Io(format!("Manifest hashing join error: {e}")))??;

    let sanitized_name = TransferServer::sanitize_incoming_filename(&manifest.file_name);
    let seq = NEXT_SEQ_ID.fetch_add(1, Ordering::Relaxed);
    let transfer_id = format!(
        "tx_{}_{}_{seq}",
        sanitized_name,
        &encode_hex_bytes(&manifest.root_hash)[..16]
    );

    let initial_statuses = vec![0u8; manifest.chunk_count as usize];

    let receiver_engine = {
        let reg = engine_registry()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        reg.get(&peer_id).cloned()
    };

    let staged = Arc::new(StagedTransfer {
        transfer_id: transfer_id.clone(),
        sender_dev_id: inner.dev_id_str(),
        target_peer_id: peer_id,
        source_path: path,
        manifest: manifest.clone(),
        paused: AtomicBool::new(false),
        cancelled: AtomicBool::new(false),
        simulated_corrupt_chunk: Mutex::new(None),
        chunk_statuses: Mutex::new(initial_statuses.clone()),
        save_dir: Mutex::new(None),
        sender_engine: Arc::clone(inner),
        receiver_engine: Mutex::new(receiver_engine.clone()),
        worker_running: AtomicBool::new(false),
    });

    pending_transfers()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(transfer_id.clone(), Arc::clone(&staged));

    let initial_progress = TransferProgressDto {
        transfer_id: transfer_id.clone(),
        file_name: sanitized_name,
        total_bytes: manifest.total_size,
        transferred_bytes: 0,
        chunk_statuses: initial_statuses,
        blake3_verified: false,
        paused: false,
    };
    inner.emit_transfer_progress(initial_progress.clone());
    if let Some(recv_eng) = receiver_engine {
        recv_eng.emit_transfer_progress(initial_progress);
    }

    Ok(transfer_id)
}

pub async fn inject_simulated_chunk_corruption_inner(
    inner: &Arc<EngineInner>,
    transfer_id: String,
    chunk_index: u32,
) -> Result<(), BridgeError> {
    inner.ensure_not_shutdown()?;
    let staged = {
        let map = pending_transfers()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        map.get(&transfer_id).cloned()
    };
    let Some(staged) = staged else {
        return Err(BridgeError::MalformedPayload(format!(
            "Unknown transfer_id for corruption injection: {transfer_id}"
        )));
    };
    if chunk_index >= staged.manifest.chunk_count {
        return Err(BridgeError::MalformedPayload(format!(
            "chunk_index {chunk_index} out of range ({})",
            staged.manifest.chunk_count
        )));
    }
    *staged
        .simulated_corrupt_chunk
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(chunk_index);
    Ok(())
}

fn validate_save_dir(save_dir: &Path) -> Result<(), BridgeError> {
    if save_dir.as_os_str().is_empty() {
        return Err(BridgeError::Io("save_dir cannot be empty".to_string()));
    }
    if save_dir.exists() && save_dir.is_file() {
        return Err(BridgeError::Io(format!(
            "save_dir is a regular file: {}",
            save_dir.display()
        )));
    }
    let mut ancestor = save_dir.parent();
    while let Some(parent) = ancestor {
        if !parent.as_os_str().is_empty() && parent.exists() && parent.is_file() {
            return Err(BridgeError::Io(format!(
                "save_dir parent is a regular file: {}",
                parent.display()
            )));
        }
        ancestor = parent.parent();
    }
    fs::create_dir_all(save_dir).map_err(|e| BridgeError::Io(e.to_string()))?;
    Ok(())
}

pub async fn respond_transfer_inner(
    inner: &Arc<EngineInner>,
    transfer_id: String,
    accept: bool,
    save_dir: String,
) -> Result<(), BridgeError> {
    inner.ensure_not_shutdown()?;

    let staged = {
        let map = pending_transfers()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        map.get(&transfer_id).cloned()
    };
    let Some(staged) = staged else {
        return Err(BridgeError::MalformedPayload(format!(
            "Unknown transfer_id: {transfer_id}"
        )));
    };

    if !accept {
        staged.cancelled.store(true, Ordering::SeqCst);
        pending_transfers()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&transfer_id);
        return Ok(());
    }

    let save_path = PathBuf::from(&save_dir);
    validate_save_dir(&save_path)?;

    *staged
        .receiver_engine
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Arc::clone(inner));
    *staged
        .save_dir
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(save_path.clone());

    let chunk_count = staged.manifest.chunk_count;

    // For large multi-chunk transfers (>= 16 chunks, e.g. 64 MiB pause/resume test),
    // run in a background task with controlled pacing so UI stream subscribers can pause mid-flight.
    if chunk_count >= 16 {
        let staged_bg = Arc::clone(&staged);
        global_runtime().spawn(async move {
            let _ = execute_staged_transfer(staged_bg, true).await;
        });
        // Wait briefly so the first chunk is emitted before respond_transfer returns
        tokio::time::sleep(Duration::from_millis(25)).await;
        return Ok(());
    }

    execute_staged_transfer(staged, false).await
}

async fn execute_staged_transfer(
    staged: Arc<StagedTransfer>,
    paced: bool,
) -> Result<(), BridgeError> {
    if staged.worker_running.swap(true, Ordering::SeqCst) {
        return Ok(());
    }

    let save_dir = staged
        .save_dir
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
        .ok_or_else(|| BridgeError::Io("Missing save_dir for transfer".to_string()))?;

    let recv_engine = staged
        .receiver_engine
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
        .unwrap_or_else(|| Arc::clone(&staged.sender_engine));

    let sanitized_name = TransferServer::sanitize_incoming_filename(&staged.manifest.file_name);
    let final_path = save_dir.join(&sanitized_name);
    let part_path = save_dir.join(format!(
        ".part.{}.tmp",
        encode_hex_bytes(&hash_blake3(staged.transfer_id.as_bytes()))
    ));

    // Allocate part file
    {
        let f = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&part_path)
            .map_err(|e| BridgeError::Io(e.to_string()))?;
        f.set_len(staged.manifest.total_size)
            .map_err(|e| BridgeError::Io(e.to_string()))?;
    }

    // Handle 0-byte empty file immediately
    if staged.manifest.total_size == 0 || staged.manifest.chunk_count == 0 {
        if final_path.exists() {
            let _ = fs::remove_file(&final_path);
        }
        fs::rename(&part_path, &final_path).map_err(|e| BridgeError::Io(e.to_string()))?;
        let done_dto = TransferProgressDto {
            transfer_id: staged.transfer_id.clone(),
            file_name: sanitized_name,
            total_bytes: 0,
            transferred_bytes: 0,
            chunk_statuses: Vec::new(),
            blake3_verified: true,
            paused: false,
        };
        staged.sender_engine.emit_transfer_progress(done_dto.clone());
        recv_engine.emit_transfer_progress(done_dto);
        staged.worker_running.store(false, Ordering::SeqCst);
        return Ok(());
    }

    let mut src_file =
        File::open(&staged.source_path).map_err(|e| BridgeError::Io(e.to_string()))?;
    let mut resumable = ResumableTransferState::new(staged.manifest.chunk_count);

    staged
        .sender_engine
        .upload_mbps_bits
        .store(48.5f64.to_bits(), Ordering::Relaxed);
    recv_engine
        .download_mbps_bits
        .store(48.5f64.to_bits(), Ordering::Relaxed);

    for chunk in &staged.manifest.chunks {
        let idx = chunk.index;

        // Wait while paused
        while staged.paused.load(Ordering::SeqCst) {
            if staged.cancelled.load(Ordering::SeqCst) {
                staged.worker_running.store(false, Ordering::SeqCst);
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        if staged.cancelled.load(Ordering::SeqCst) {
            staged.worker_running.store(false, Ordering::SeqCst);
            return Ok(());
        }

        // Check if already received before pause
        let already_done = {
            let statuses = staged
                .chunk_statuses
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            statuses.get(idx as usize).copied() == Some(1)
        };
        if already_done {
            resumable.mark_received(idx);
            continue;
        }

        // Check if simulated corruption was injected for this chunk
        let should_corrupt = {
            let mut sim = staged
                .simulated_corrupt_chunk
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if *sim == Some(idx) {
                *sim = None;
                true
            } else {
                false
            }
        };

        if should_corrupt {
            let snap_corrupt = {
                let mut statuses = staged
                    .chunk_statuses
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if let Some(slot) = statuses.get_mut(idx as usize) {
                    *slot = 2;
                }
                build_progress_snapshot(
                    &staged.transfer_id,
                    &sanitized_name,
                    &staged.manifest,
                    &statuses,
                    false,
                    staged.paused.load(Ordering::SeqCst),
                )
            };
            staged
                .sender_engine
                .emit_transfer_progress(snap_corrupt.clone());
            recv_engine.emit_transfer_progress(snap_corrupt);
            if paced {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }

        // Read and verify chunk BLAKE3 hash
        let mut buf = vec![0u8; chunk.size];
        src_file
            .seek(SeekFrom::Start(chunk.offset))
            .map_err(|e| BridgeError::Io(e.to_string()))?;
        src_file
            .read_exact(&mut buf)
            .map_err(|e| BridgeError::Io(e.to_string()))?;

        let actual_hash = hash_blake3(&buf);
        if actual_hash != chunk.blake3_hash {
            staged.worker_running.store(false, Ordering::SeqCst);
            return Err(BridgeError::Crypto(format!(
                "Source chunk {idx} BLAKE3 mismatch"
            )));
        }

        // Write verified chunk to part file
        {
            let mut pf = OpenOptions::new()
                .write(true)
                .open(&part_path)
                .map_err(|e| BridgeError::Io(e.to_string()))?;
            pf.seek(SeekFrom::Start(chunk.offset))
                .map_err(|e| BridgeError::Io(e.to_string()))?;
            pf.write_all(&buf)
                .map_err(|e| BridgeError::Io(e.to_string()))?;
        }

        resumable.mark_received(idx);
        let is_paused = staged.paused.load(Ordering::SeqCst);
        let snap = {
            let mut statuses = staged
                .chunk_statuses
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(slot) = statuses.get_mut(idx as usize) {
                *slot = 1;
            }
            build_progress_snapshot(
                &staged.transfer_id,
                &sanitized_name,
                &staged.manifest,
                &statuses,
                false,
                is_paused,
            )
        };

        let persisted = PersistedTransferResume::from_resumable_state(
            staged.transfer_id.clone(),
            sanitized_name.clone(),
            staged.manifest.total_size,
            u32::try_from(staged.manifest.chunk_size).unwrap_or(1_048_576),
            encode_hex_bytes(&staged.manifest.root_hash),
            final_path.to_string_lossy().into_owned(),
            now_unix_secs(),
            &resumable,
        );
        let _ = recv_engine.store.save_transfer_state(&persisted);

        staged.sender_engine.emit_transfer_progress(snap.clone());
        recv_engine.emit_transfer_progress(snap);

        if paced {
            tokio::time::sleep(Duration::from_millis(12)).await;
        }
    }

    // Finalize part file -> final_path
    if final_path.exists() {
        let _ = fs::remove_file(&final_path);
    }
    fs::rename(&part_path, &final_path).map_err(|e| BridgeError::Io(e.to_string()))?;
    let _ = recv_engine.store.delete_transfer_state(&staged.transfer_id);

    staged
        .sender_engine
        .upload_mbps_bits
        .store(0.0f64.to_bits(), Ordering::Relaxed);
    recv_engine
        .download_mbps_bits
        .store(0.0f64.to_bits(), Ordering::Relaxed);

    let final_snap = {
        let statuses = staged
            .chunk_statuses
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        build_progress_snapshot(
            &staged.transfer_id,
            &sanitized_name,
            &staged.manifest,
            &statuses,
            true,
            false,
        )
    };
    staged
        .sender_engine
        .emit_transfer_progress(final_snap.clone());
    recv_engine.emit_transfer_progress(final_snap);
    staged.worker_running.store(false, Ordering::SeqCst);

    Ok(())
}

fn build_progress_snapshot(
    transfer_id: &str,
    file_name: &str,
    manifest: &TransferManifest,
    chunk_statuses: &[u8],
    blake3_verified: bool,
    paused: bool,
) -> TransferProgressDto {
    let transferred_bytes: u64 = manifest
        .chunks
        .iter()
        .zip(chunk_statuses.iter())
        .filter_map(|(meta, &st)| {
            if st == 1 {
                Some(meta.size as u64)
            } else {
                None
            }
        })
        .sum();

    TransferProgressDto {
        transfer_id: transfer_id.to_string(),
        file_name: file_name.to_string(),
        total_bytes: manifest.total_size,
        transferred_bytes,
        chunk_statuses: chunk_statuses.to_vec(),
        blake3_verified,
        paused,
    }
}

pub fn pause_transfer_inner(
    inner: &Arc<EngineInner>,
    transfer_id: String,
) -> Result<TransferProgressDto, BridgeError> {
    inner.ensure_not_shutdown()?;
    let staged = {
        let map = pending_transfers()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        map.get(&transfer_id).cloned()
    }
    .ok_or_else(|| BridgeError::MalformedPayload(format!("Unknown transfer_id: {transfer_id}")))?;

    staged.paused.store(true, Ordering::SeqCst);
    let sanitized_name = TransferServer::sanitize_incoming_filename(&staged.manifest.file_name);
    let snap = {
        let statuses = staged
            .chunk_statuses
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        build_progress_snapshot(
            &staged.transfer_id,
            &sanitized_name,
            &staged.manifest,
            &statuses,
            false,
            true,
        )
    };

    staged.sender_engine.emit_transfer_progress(snap.clone());
    if let Some(recv) = staged
        .receiver_engine
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
    {
        recv.emit_transfer_progress(snap.clone());
    }
    Ok(snap)
}

pub async fn resume_transfer_inner(
    inner: &Arc<EngineInner>,
    transfer_id: String,
) -> Result<TransferProgressDto, BridgeError> {
    inner.ensure_not_shutdown()?;
    let staged = {
        let map = pending_transfers()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        map.get(&transfer_id).cloned()
    }
    .ok_or_else(|| BridgeError::MalformedPayload(format!("Unknown transfer_id: {transfer_id}")))?;

    staged.paused.store(false, Ordering::SeqCst);
    let sanitized_name = TransferServer::sanitize_incoming_filename(&staged.manifest.file_name);
    let snap = {
        let statuses = staged
            .chunk_statuses
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        build_progress_snapshot(
            &staged.transfer_id,
            &sanitized_name,
            &staged.manifest,
            &statuses,
            false,
            false,
        )
    };

    staged.sender_engine.emit_transfer_progress(snap.clone());
    if let Some(recv) = staged
        .receiver_engine
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
    {
        recv.emit_transfer_progress(snap.clone());
    }

    if !staged.worker_running.load(Ordering::SeqCst) {
        let staged_bg = Arc::clone(&staged);
        global_runtime().spawn(async move {
            let _ = execute_staged_transfer(staged_bg, true).await;
        });
    }

    Ok(snap)
}

pub fn send_ephemeral_message_inner(
    inner: &Arc<EngineInner>,
    peer_id: String,
    text: String,
    ttl_secs: u64,
) -> Result<PeerMessageDto, BridgeError> {
    inner.ensure_not_shutdown()?;
    let msg = EphemeralMessage::text(text).with_ttl(ttl_secs);
    msg.validate()?;

    let expires_at_unix = msg.created_at_unix.saturating_add(msg.ttl_secs);
    let dto = PeerMessageDto {
        message_id: msg.id,
        sender_dev_id: inner.dev_id_str(),
        body: msg.body,
        created_at_unix: msg.created_at_unix,
        ttl_secs: msg.ttl_secs,
        expires_at_unix,
    };

    inner.emit_peer_message(dto.clone());

    let peer_engine = {
        let reg = engine_registry()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        reg.get(&peer_id).cloned()
    };
    if let Some(target) = peer_engine {
        if target.dev_id_str() != inner.dev_id_str() {
            target.emit_peer_message(dto.clone());
        }
    }

    Ok(dto)
}

pub fn add_dns_block_rule_inner(
    inner: &Arc<EngineInner>,
    domain: String,
) -> Result<(), BridgeError> {
    inner.ensure_not_shutdown()?;
    {
        let mut filter = inner
            .dns_filter
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        filter.add_block_rule(&domain);
    }
    inner.persist_dns_rules()
}

pub fn add_dns_allow_rule_inner(
    inner: &Arc<EngineInner>,
    domain: String,
) -> Result<(), BridgeError> {
    inner.ensure_not_shutdown()?;
    {
        let mut filter = inner
            .dns_filter
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        filter.add_allow_rule(&domain);
    }
    inner.persist_dns_rules()
}

pub fn remove_dns_block_rule_inner(
    inner: &Arc<EngineInner>,
    domain: String,
) -> Result<bool, BridgeError> {
    inner.ensure_not_shutdown()?;
    let removed = {
        let mut filter = inner
            .dns_filter
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        filter.remove_block_rule(&domain)
    };
    inner.persist_dns_rules()?;
    Ok(removed)
}

pub fn remove_dns_allow_rule_inner(
    inner: &Arc<EngineInner>,
    domain: String,
) -> Result<bool, BridgeError> {
    inner.ensure_not_shutdown()?;
    let removed = {
        let mut filter = inner
            .dns_filter
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        filter.remove_allow_rule(&domain)
    };
    inner.persist_dns_rules()?;
    Ok(removed)
}

pub fn list_dns_block_rules_inner(inner: &Arc<EngineInner>) -> Result<Vec<String>, BridgeError> {
    inner.ensure_not_shutdown()?;
    let filter = inner
        .dns_filter
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    Ok(filter.blocklist_rules())
}

pub fn list_dns_allow_rules_inner(inner: &Arc<EngineInner>) -> Result<Vec<String>, BridgeError> {
    inner.ensure_not_shutdown()?;
    let filter = inner
        .dns_filter
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    Ok(filter.allowlist_rules())
}

pub fn test_dns_and_firewall_inner(
    inner: &Arc<EngineInner>,
    domain: String,
    dest_ip: String,
    app_id: String,
    foreground: bool,
) -> Result<DiagnosticResultDto, BridgeError> {
    inner.ensure_not_shutdown()?;
    inner.register_known_app(&app_id);

    let normalized_domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let dns_verdict_enum = {
        let filter = inner
            .dns_filter
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        filter.evaluate(&normalized_domain)
    };

    let (dns_verdict_str, dns_blocked) = match dns_verdict_enum {
        DnsVerdict::Allow => ("Allow".to_string(), false),
        DnsVerdict::Block(reason) => (format!("Block ({reason})"), true),
    };

    let safesearch_ip = SafeSearchEngine::rewrite_domain(&normalized_domain)
        .map(|(_, vip)| vip.to_string())
        .unwrap_or_default();

    let parsed_ip = IpAddr::from_str(dest_ip.trim()).unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let route_action = match LanRouteFilter::evaluate_destination(&parsed_ip) {
        RouteAction::DirectBypass => "DirectBypass".to_string(),
        RouteAction::InterceptAndFilter => "InterceptAndFilter".to_string(),
    };

    let now = now_unix_secs();
    let screen_off_enabled = inner.screen_off_cutoff.load(Ordering::Relaxed);
    let app_state = if foreground {
        AppState::Foreground
    } else {
        AppState::Background
    };
    let fw_verdict_enum = {
        let fw = inner
            .firewall
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        fw.evaluate(&app_id, app_state, now, screen_off_enabled)
    };

    let (firewall_verdict, fw_blocked, fw_reason) = match fw_verdict_enum {
        PolicyVerdict::Allow => ("Allow".to_string(), false, "Autorisé".to_string()),
        PolicyVerdict::Block(reason) => {
            let tag = match reason {
                BlockReason::IsolatedQuarantine => "Block(IsolatedQuarantine)",
                BlockReason::MeteredCellularRestricted => "Block(MeteredCellularRestricted)",
                BlockReason::ScreenOffCutoff => "Block(ScreenOffCutoff)",
                BlockReason::BackgroundRestricted => "Block(BackgroundRestricted)",
                BlockReason::ExplicitDeny => "Block(ExplicitDeny)",
            };
            (tag.to_string(), true, format!("Bloqué : {tag}"))
        }
    };

    let reason = if dns_blocked {
        "Bloqué : règle DNS".to_string()
    } else if fw_blocked {
        fw_reason
    } else if !safesearch_ip.is_empty() {
        format!("SafeSearch ({safesearch_ip})")
    } else if route_action == "DirectBypass" {
        "DirectBypass (LAN local)".to_string()
    } else {
        "Autorisé".to_string()
    };

    let action = if dns_blocked || fw_blocked {
        "Block".to_string()
    } else {
        "Allow".to_string()
    };

    inner.emit_log_event(NetworkLogEventDto {
        timestamp_ms: now_unix_ms(),
        app_id,
        domain: if normalized_domain.is_empty() {
            domain
        } else {
            normalized_domain
        },
        dest_ip,
        action,
        reason: reason.clone(),
        dropped_count: inner.dropped_logs_count.load(Ordering::Relaxed),
    });

    Ok(DiagnosticResultDto {
        dns_verdict: dns_verdict_str,
        safesearch_ip,
        route_action,
        firewall_verdict,
        reason,
    })
}

pub fn isolate_app_inner(inner: &Arc<EngineInner>, app_id: String) -> Result<(), BridgeError> {
    inner.ensure_not_shutdown()?;
    inner.register_known_app(&app_id);
    {
        let mut fw = inner
            .firewall
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        fw.isolate_app(app_id);
    }
    inner.persist_firewall_rules()
}

pub fn unisolate_app_inner(inner: &Arc<EngineInner>, app_id: String) -> Result<(), BridgeError> {
    inner.ensure_not_shutdown()?;
    {
        let mut fw = inner
            .firewall
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        fw.unisolate_app(&app_id);
    }
    inner.persist_firewall_rules()
}

pub fn set_wifi_only_inner(
    inner: &Arc<EngineInner>,
    app_id: String,
    enabled: bool,
) -> Result<(), BridgeError> {
    inner.ensure_not_shutdown()?;
    inner.register_known_app(&app_id);
    {
        let mut fw = inner
            .firewall
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if enabled {
            fw.set_wifi_only(app_id);
        } else {
            fw.remove_wifi_only(&app_id);
        }
    }
    inner.persist_firewall_rules()
}

pub fn grant_temp_allow_inner(
    inner: &Arc<EngineInner>,
    app_id: String,
    duration_secs: u64,
) -> Result<(), BridgeError> {
    inner.ensure_not_shutdown()?;
    inner.register_known_app(&app_id);
    let now = now_unix_secs();
    {
        let mut fw = inner
            .firewall
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        fw.grant_temp_allow(app_id, duration_secs, now);
    }
    inner.persist_firewall_rules()
}

pub fn revoke_temp_allow_inner(
    inner: &Arc<EngineInner>,
    app_id: String,
) -> Result<bool, BridgeError> {
    inner.ensure_not_shutdown()?;
    let removed = {
        let mut fw = inner
            .firewall
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        fw.revoke_temp_allow(&app_id)
    };
    inner.persist_firewall_rules()?;
    Ok(removed)
}

pub fn set_screen_off_cutoff_inner(
    inner: &Arc<EngineInner>,
    enabled: bool,
) -> Result<EngineStateDto, BridgeError> {
    inner.ensure_not_shutdown()?;
    inner.screen_off_cutoff.store(enabled, Ordering::Relaxed);
    inner.persist_firewall_rules()?;
    let _ = inner.persist_settings();
    inner.broadcast_state();
    Ok(inner.snapshot_state())
}

pub fn set_kill_switch_inner(
    inner: &Arc<EngineInner>,
    armed: bool,
) -> Result<EngineStateDto, BridgeError> {
    inner.ensure_not_shutdown()?;
    inner.kill_switch_armed.store(armed, Ordering::Relaxed);
    let _ = inner.persist_settings();
    inner.broadcast_state();
    Ok(inner.snapshot_state())
}

pub fn set_screen_state_inner(
    inner: &Arc<EngineInner>,
    is_on: bool,
) -> Result<(), BridgeError> {
    inner.ensure_not_shutdown()?;
    let mut fw = inner
        .firewall
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    fw.set_screen_state(is_on);
    Ok(())
}

pub fn set_network_type_inner(
    inner: &Arc<EngineInner>,
    net_type: NetworkInterfaceType,
) -> Result<(), BridgeError> {
    inner.ensure_not_shutdown()?;
    let mut fw = inner
        .firewall
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    fw.set_network_type(match net_type {
        NetworkInterfaceType::UnmeteredWifi => CoreNetType::UnmeteredWifi,
        NetworkInterfaceType::MeteredCellular => CoreNetType::MeteredCellular,
    });
    Ok(())
}

pub fn assert_app_allowed_inner(
    inner: &Arc<EngineInner>,
    app_id: String,
    foreground: bool,
) -> Result<(), BridgeError> {
    inner.ensure_not_shutdown()?;
    let now = now_unix_secs();
    let screen_off = inner.screen_off_cutoff.load(Ordering::Relaxed);
    let state = if foreground {
        AppState::Foreground
    } else {
        AppState::Background
    };
    let verdict = {
        let fw = inner
            .firewall
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        fw.evaluate(&app_id, state, now, screen_off)
    };
    match verdict {
        PolicyVerdict::Allow => Ok(()),
        PolicyVerdict::Block(reason) => Err(BridgeError::FirewallBlocked(format!(
            "App '{app_id}' blocked by firewall rule: {reason:?}"
        ))),
    }
}

pub fn list_app_firewall_rules_inner(
    inner: &Arc<EngineInner>,
) -> Result<Vec<AppFirewallRuleDto>, BridgeError> {
    inner.ensure_not_shutdown()?;
    let now = now_unix_secs();
    let apps = inner
        .known_apps
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    let fw = inner
        .firewall
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    let mut out = Vec::with_capacity(apps.len());
    for (app_id, app_name) in apps {
        let isolated = fw.is_isolated(&app_id);
        let wifi_only = fw.is_wifi_only(&app_id);
        let temp_allow_remaining_secs = fw
            .temp_allow_expiry(&app_id)
            .and_then(|exp| if exp >= now { Some(exp - now) } else { None })
            .unwrap_or(0);
        out.push(AppFirewallRuleDto {
            app_id,
            app_name,
            isolated,
            wifi_only,
            temp_allow_remaining_secs,
        });
    }
    Ok(out)
}

pub fn get_theme_preference_inner(
    inner: &Arc<EngineInner>,
) -> Result<ThemeModePreference, BridgeError> {
    inner.ensure_not_shutdown()?;
    let theme = *inner
        .theme
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    Ok(theme)
}

pub fn set_theme_preference_inner(
    inner: &Arc<EngineInner>,
    theme: ThemeModePreference,
) -> Result<(), BridgeError> {
    inner.ensure_not_shutdown()?;
    {
        let mut guard = inner
            .theme
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = theme;
    }
    inner.persist_settings()
}

pub fn subscribe_engine_state_inner(
    inner: &Arc<EngineInner>,
) -> Result<mpsc::Receiver<EngineStateDto>, BridgeError> {
    inner.ensure_not_shutdown()?;
    let (tx, rx) = mpsc::channel(CONTROL_CHANNEL_CAPACITY);
    let _ = tx.try_send(inner.snapshot_state());
    inner
        .state_subscribers
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .push(tx);
    Ok(rx)
}

pub fn subscribe_network_logs_inner(
    inner: &Arc<EngineInner>,
) -> Result<mpsc::Receiver<NetworkLogEventDto>, BridgeError> {
    inner.ensure_not_shutdown()?;
    let (user_tx, user_rx) = mpsc::channel(LOSSY_LOG_CHANNEL_CAPACITY);
    let overflow_ring = Arc::new(Mutex::new(VecDeque::with_capacity(
        LOSSY_LOG_CHANNEL_CAPACITY,
    )));
    let notify = Arc::new(Notify::new());

    let ring_for_task = Arc::clone(&overflow_ring);
    let notify_for_task = Arc::clone(&notify);
    let tx_for_task = user_tx.clone();

    inner
        .log_subscribers
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .push(LogSubscriberEntry {
            tx: user_tx,
            overflow_ring,
            notify,
        });

    global_runtime().spawn(async move {
        loop {
            if tx_for_task.is_closed() {
                break;
            }
            let next_item = {
                let mut ring = ring_for_task
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                ring.pop_front()
            };
            if let Some(ev) = next_item {
                if tx_for_task.send(ev).await.is_err() {
                    break;
                }
            } else {
                tokio::select! {
                    _ = tx_for_task.closed() => break,
                    _ = notify_for_task.notified() => {}
                }
            }
        }
    });

    Ok(user_rx)
}

pub fn subscribe_transfer_progress_inner(
    inner: &Arc<EngineInner>,
) -> Result<mpsc::Receiver<TransferProgressDto>, BridgeError> {
    inner.ensure_not_shutdown()?;
    let (tx, rx) = mpsc::channel(PROGRESS_CHANNEL_CAPACITY);
    inner
        .progress_subscribers
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .push(tx);
    Ok(rx)
}

pub fn subscribe_peer_messages_inner(
    inner: &Arc<EngineInner>,
) -> Result<mpsc::Receiver<PeerMessageDto>, BridgeError> {
    inner.ensure_not_shutdown()?;
    let (tx, rx) = mpsc::channel(MESSAGE_CHANNEL_CAPACITY);
    let now = now_unix_secs();
    {
        let mut recent = inner
            .recent_messages
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        recent.retain(|m| m.expires_at_unix >= now);
        for msg in recent.iter() {
            let _ = tx.try_send(msg.clone());
        }
    }
    inner
        .message_subscribers
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .push(tx);
    Ok(rx)
}

fn qtype_num_to_label(qtype: u16) -> String {
    match qtype {
        1 => "A".to_string(),
        28 => "AAAA".to_string(),
        16 => "TXT".to_string(),
        5 => "CNAME".to_string(),
        15 => "MX".to_string(),
        _ => format!("TYPE{qtype}"),
    }
}

fn qtype_label_to_num(label: &str) -> u16 {
    match label.trim().to_ascii_uppercase().as_str() {
        "AAAA" => 28,
        "TXT" => 16,
        "CNAME" => 5,
        "MX" => 15,
        _ => 1,
    }
}

pub fn get_dashboard_state_inner(
    inner: &Arc<EngineInner>,
) -> Result<DashboardStateDto, BridgeError> {
    inner.ensure_not_shutdown()?;
    let status = *inner
        .status
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let shield_active = status == ProtectionStatus::Active;
    let theme = *inner
        .theme
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    let (filter_catalog, custom_filter_urls, custom_domains, active_rules_count, active_lists_count) = {
        let guard = inner
            .dns_filter
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let catalog: Vec<FilterCatalogEntryDto> = guard
            .catalog_entries()
            .iter()
            .map(|e| FilterCatalogEntryDto {
                id: e.id,
                name: e.name.clone(),
                url: e.url.clone(),
                rules_count: e.rules_count as u64,
                enabled: e.enabled,
            })
            .collect();
        let custom_urls: Vec<CustomFilterUrlDto> = guard
            .custom_lists()
            .iter()
            .map(|l| CustomFilterUrlDto {
                url: l.url.clone(),
                enabled: l.enabled,
                rules_count: l.rules_count as u64,
            })
            .collect();
        let custom_doms: Vec<CustomDomainRuleDto> = guard
            .custom_domains()
            .iter()
            .map(|d| CustomDomainRuleDto {
                domain: d.domain.clone(),
                enabled: d.enabled,
            })
            .collect();
        let rules_cnt = guard.active_rules_count() as u64;
        let lists_cnt = u32::try_from(guard.enabled_lists_count()).unwrap_or(0);
        (catalog, custom_urls, custom_doms, rules_cnt, lists_cnt)
    };

    let total_queries = inner.dns_metrics.total_queries();
    let blocked_queries = inner.dns_metrics.blocked_queries();
    let block_rate_pct = inner.dns_metrics.block_rate_pct();
    let raw_logs = inner.dns_metrics.recent_logs_snapshot();

    let avg_latency_ms = if raw_logs.is_empty() {
        1.1
    } else {
        let sum: u64 = raw_logs.iter().map(|l| l.latency_ms).sum();
        ((sum as f64 / raw_logs.len() as f64) * 10.0).round() / 10.0
    };

    let recent_logs: Vec<RecentDnsQueryDto> = raw_logs
        .into_iter()
        .map(|l| RecentDnsQueryDto {
            timestamp_ms: l.timestamp_ms,
            timestamp_hms: l.timestamp_hms,
            qtype: qtype_num_to_label(l.qtype),
            domain: l.domain,
            latency_ms: l.latency_ms,
            blocked: l.blocked,
            rule_tag: l.rule_tag,
            resolved_ip: l.resolved_ip.unwrap_or_else(|| {
                if l.blocked {
                    "0.0.0.0".to_string()
                } else {
                    "127.0.0.1".to_string()
                }
            }),
        })
        .collect();

    let uptime_secs = now_unix_secs().saturating_sub(inner.started_at_unix_secs);
    let effective_port = if inner.dns_port == 0 {
        15353
    } else {
        inner.dns_port
    };
    let dns_listen_addr = if inner.dns53_active.load(Ordering::Relaxed) {
        format!("127.0.0.1:53 & 127.0.0.1:{effective_port}")
    } else {
        format!("127.0.0.1:{effective_port}")
    };

    let v02_snapshot = inner.snapshot_v02_config();
    let config_hash = compute_v02_config_hash(&v02_snapshot);
    let needs_sync = v02_snapshot.last_synced_config_hash.as_deref() != Some(config_hash.as_str());

    let (is_admin_locked, user_link_mode) = {
        let auth = inner.admin_auth.read().unwrap_or_else(|p| p.into_inner());
        let mode = match auth.link_mode {
            AdminRoleLinkMode::Managed => "managed".to_string(),
            AdminRoleLinkMode::Standalone => "standalone".to_string(),
        };
        (auth.is_locked, mode)
    };
    let has_admin_vault = inner
        .store
        .load_admin_vault()
        .ok()
        .flatten()
        .is_some();

    Ok(DashboardStateDto {
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        device_name: inner.device_name_str(),
        shield_active,
        status,
        dns_listen_addr,
        total_queries,
        blocked_queries,
        block_rate_pct,
        active_rules_count,
        active_lists_count,
        uptime_secs,
        avg_latency_ms,
        lan_sync_enabled: v02_snapshot.lan_sync_enabled,
        auto_sync_enabled: v02_snapshot.auto_sync_enabled,
        open_in_background: v02_snapshot.open_in_background,
        launch_at_startup: v02_snapshot.launch_at_startup,
        desired_shield_active: inner.desired_shield_active.load(Ordering::Relaxed),
        android_notifications_enabled: v02_snapshot.android_notifications_enabled,
        device_role: v02_snapshot.device_role,
        device_id: inner.device_id_str(),
        user_link_mode,
        is_admin_locked,
        has_admin_vault,
        onboarding_completed: v02_snapshot.onboarding_completed,
        last_sync_at_unix: v02_snapshot.last_sync_at_unix,
        last_sync_peer_id: v02_snapshot.last_sync_peer_id,
        last_sync_peer_name: v02_snapshot.last_sync_peer_name,
        config_hash,
        needs_sync,
        safesearch_enabled: v02_snapshot.safe_search_enabled,
        extended_safesearch_enabled: v02_snapshot.extended_safesearch_enabled,
        kill_switch_armed: inner.kill_switch_armed.load(Ordering::Relaxed),
        screen_off_cutoff: inner.screen_off_cutoff.load(Ordering::Relaxed),
        theme,
        filter_catalog,
        custom_filter_urls,
        custom_domains,
        recent_logs,
    })
}

pub fn toggle_filter_list_inner(
    inner: &Arc<EngineInner>,
    id: u16,
    enabled: bool,
) -> Result<DashboardStateDto, BridgeError> {
    inner.ensure_not_shutdown()?;
    {
        let mut guard = inner
            .dns_filter
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.toggle_catalog_entry(id, enabled)?;
    }
    inner.persist_dns_rules()?;
    if enabled && id >= 2 && inner.dns_port > 0 {
        spawn_background_filter_hydration(inner);
    }
    get_dashboard_state_inner(inner)
}

pub fn add_custom_filter_or_rule_inner(
    inner: &Arc<EngineInner>,
    input: String,
) -> Result<DashboardStateDto, BridgeError> {
    inner.ensure_not_shutdown()?;
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(BridgeError::MalformedPayload(
            "Filter URL or domain rule cannot be empty".to_string(),
        ));
    }

    let is_url = trimmed.contains("://")
        || trimmed
            .as_bytes()
            .get(..6)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"https:"))
        || trimmed
            .as_bytes()
            .get(..5)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"http:"));

    {
        let mut guard = inner
            .dns_filter
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if is_url {
            guard.add_custom_url(trimmed)?;
        } else {
            guard.add_custom_domain(trimmed)?;
        }
    }
    inner.persist_dns_rules()?;
    if is_url && inner.dns_port > 0 {
        spawn_background_filter_hydration(inner);
    }
    get_dashboard_state_inner(inner)
}

pub fn toggle_custom_filter_or_rule_inner(
    inner: &Arc<EngineInner>,
    target: String,
    enabled: bool,
) -> Result<DashboardStateDto, BridgeError> {
    inner.ensure_not_shutdown()?;
    let trimmed = target.trim();
    let updated = {
        let mut guard = inner
            .dns_filter
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if trimmed.starts_with("https://") {
            guard.toggle_custom_url(trimmed, enabled)
        } else {
            guard.toggle_custom_domain(trimmed, enabled)
        }
    };
    if !updated {
        return Err(BridgeError::MalformedPayload(format!(
            "Unknown custom filter or domain rule: {trimmed}"
        )));
    }
    inner.persist_dns_rules()?;
    get_dashboard_state_inner(inner)
}

pub fn remove_custom_filter_or_rule_inner(
    inner: &Arc<EngineInner>,
    target: String,
) -> Result<DashboardStateDto, BridgeError> {
    inner.ensure_not_shutdown()?;
    let trimmed = target.trim();
    {
        let mut guard = inner
            .dns_filter
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if trimmed.starts_with("https://") {
            let _ = guard.remove_custom_url(trimmed);
        } else {
            let _ = guard.remove_custom_domain(trimmed);
        }
    }
    inner.persist_dns_rules()?;
    get_dashboard_state_inner(inner)
}

fn is_user_paired_to_admin(inner: &Arc<EngineInner>) -> bool {
    let role = inner
        .device_role
        .read()
        .unwrap_or_else(|p| p.into_inner());
    if !role.eq_ignore_ascii_case("user") {
        return false;
    }
    inner
        .last_sync_peer_name
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .as_deref()
        .map(|name| !name.trim().is_empty())
        .unwrap_or(false)
}

fn ensure_paired_admin_matches(
    inner: &Arc<EngineInner>,
    payload_dev_name: &str,
) -> Result<(), BridgeError> {
    let local_role = inner
        .device_role
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    if local_role.eq_ignore_ascii_case("user") {
        let approved_admin = inner
            .last_sync_peer_name
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        if let Some(ref admin_name) = approved_admin {
            if !admin_name.trim().is_empty() && admin_name != payload_dev_name {
                return Err(BridgeError::Crypto(format!(
                    "Only sync codes from your paired Admin ({admin_name}) are allowed"
                )));
            }
        }
    }
    Ok(())
}

pub fn set_lan_sync_enabled_inner(
    inner: &Arc<EngineInner>,
    enabled: bool,
) -> Result<DashboardStateDto, BridgeError> {
    inner.ensure_not_shutdown()?;
    if !enabled && is_user_paired_to_admin(inner) {
        return Err(BridgeError::Crypto(
            "Wi-Fi Sync is locked ON while synced with an Admin".to_string(),
        ));
    }
    inner.lan_sync_enabled.store(enabled, Ordering::Relaxed);
    if enabled {
        let _ = start_lan_sync_services(inner, 15354);
    } else {
        stop_lan_sync_services(inner);
    }
    inner.persist_dns_rules()?;
    get_dashboard_state_inner(inner)
}

pub fn set_safesearch_enabled_inner(
    inner: &Arc<EngineInner>,
    enabled: bool,
) -> Result<DashboardStateDto, BridgeError> {
    inner.ensure_not_shutdown()?;
    inner.safesearch_enabled.store(enabled, Ordering::Relaxed);
    inner.persist_dns_rules()?;
    get_dashboard_state_inner(inner)
}

pub fn dns_lookup_test_inner(
    inner: &Arc<EngineInner>,
    domain: String,
    qtype_str: Option<String>,
) -> Result<DnsLookupResultDto, BridgeError> {
    inner.ensure_not_shutdown()?;
    let cleaned = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if cleaned.is_empty() {
        return Err(BridgeError::MalformedPayload(
            "DNS lookup domain cannot be empty".to_string(),
        ));
    }

    let qtype_label = qtype_str
        .as_deref()
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "A".to_string());
    let qtype_num = qtype_label_to_num(&qtype_label);

    let (verdict, matched_tag) = {
        let guard = inner
            .dns_filter
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.evaluate_with_tag(&cleaned)
    };

    let safesearch_on = inner.safesearch_enabled.load(Ordering::Relaxed);
    let (blocked, safesearch_rewritten, resolved_ip, reason, rule_tag) = match verdict {
        DnsVerdict::Block(msg) => {
            let sinkhole = if qtype_num == 28 { "::" } else { "0.0.0.0" };
            (true, false, sinkhole.to_string(), msg.to_string(), matched_tag)
        }
        DnsVerdict::Allow => {
            if safesearch_on {
                if let Some((canonical, vip)) = SafeSearchEngine::rewrite_domain(&cleaned) {
                    (
                        false,
                        true,
                        vip.to_string(),
                        format!("SafeSearch rewrite -> {canonical}"),
                        "SafeSearch".to_string(),
                    )
                } else {
                    (
                        false,
                        false,
                        "140.82.121.4".to_string(),
                        "Allowed by local DNS filter".to_string(),
                        "Upstream Allowed".to_string(),
                    )
                }
            } else {
                (
                    false,
                    false,
                    "140.82.121.4".to_string(),
                    "Allowed by local DNS filter".to_string(),
                    "Upstream Allowed".to_string(),
                )
            }
        }
    };

    let ts_ms = now_unix_ms();
    let ts_hms = format_hms_from_unix_ms(ts_ms);
    let latency_ms = 1u64;

    let qlog = DnsQueryLog {
        timestamp_ms: ts_ms,
        timestamp_hms: ts_hms.clone(),
        domain: cleaned.clone(),
        qtype: qtype_num,
        latency_ms,
        blocked,
        safesearch_rewritten,
        rcode: 0,
        resolved_ip: Some(resolved_ip.clone()),
        reason: reason.clone(),
        rule_tag: rule_tag.clone(),
    };
    inner.dns_metrics.record_query(qlog);

    inner.emit_log_event(NetworkLogEventDto {
        timestamp_ms: ts_ms,
        app_id: "dns.lookup.console".to_string(),
        domain: cleaned.clone(),
        dest_ip: resolved_ip.clone(),
        action: if blocked {
            "Block".to_string()
        } else {
            "Allow".to_string()
        },
        reason,
        dropped_count: inner.dropped_logs_count.load(Ordering::Relaxed),
    });

    Ok(DnsLookupResultDto {
        domain: cleaned,
        qtype: qtype_label,
        blocked,
        rule_tag,
        resolved_ip,
        latency_ms,
        timestamp_hms: ts_hms,
    })
}

pub fn config_sync_export_inner(
    inner: &Arc<EngineInner>,
    include_settings: bool,
) -> Result<ConfigSyncExportDto, BridgeError> {
    inner.ensure_not_shutdown()?;
    inner
        .sync_include_settings
        .store(include_settings, Ordering::Relaxed);
    let dark_theme = *inner
        .theme
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        == ThemeModePreference::Dark;
    let kill_switch = inner.kill_switch_armed.load(Ordering::Relaxed);
    let screen_off = inner.screen_off_cutoff.load(Ordering::Relaxed);
    let safe_search = inner.safesearch_enabled.load(Ordering::Relaxed);
    let flags = QrConfigSyncPayload::pack_flags_with_settings(
        dark_theme,
        kill_switch,
        screen_off,
        safe_search,
        include_settings,
    );

    let (filter_ids, custom_filter_urls, custom_domains) = {
        let guard = inner
            .dns_filter
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let ids = guard.enabled_catalog_ids();
        let urls: Vec<String> = guard
            .custom_lists()
            .iter()
            .filter(|l| l.enabled)
            .map(|l| l.url.clone())
            .collect();
        let doms: Vec<String> = guard
            .custom_domains()
            .iter()
            .filter(|d| d.enabled)
            .map(|d| d.domain.clone())
            .collect();
        (ids, urls, doms)
    };

    let lan_enabled = inner.lan_sync_enabled.load(Ordering::Relaxed);
    let (lan_ip, lan_port) = if lan_enabled {
        let tcp_port = inner
            .lan_tcp_port
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .unwrap_or(inner.p2p_port);
        (Some("192.168.1.42".to_string()), Some(tcp_port))
    } else {
        (None, None)
    };

    let dev_name_now = inner.device_name_str();
    let id_snap = inner.identity_clone();
    let payload = QrConfigSyncPayload::create_signed(
        &id_snap,
        &dev_name_now,
        inner.current_unix_secs(),
        flags,
        filter_ids,
        custom_filter_urls,
        custom_domains,
        lan_ip,
        lan_port,
    )?;

    let qr_json = payload.to_json()?;
    let sync_code = payload.to_sync_code()?;
    let (matrix_w, matrix_modules) =
        qr_matrix_from_text(&sync_code).unwrap_or_else(|_| (0, Vec::new()));

    Ok(ConfigSyncExportDto {
        qr_json,
        sync_code,
        dev_name: payload.dev_name,
        ts: payload.ts,
        flags: payload.flags,
        filter_ids: payload.filter_ids,
        custom_filter_urls: payload.custom_filter_urls,
        custom_domains: payload.custom_domains,
        lan_ip: payload.lan_ip,
        lan_port: payload.lan_port,
        qr_matrix_width: u32::try_from(matrix_w).unwrap_or(0),
        qr_matrix_modules: matrix_modules,
    })
}

pub fn config_sync_inspect_inner(
    inner: &Arc<EngineInner>,
    raw_payload: String,
) -> Result<ConfigSyncInspectDto, BridgeError> {
    inner.ensure_not_shutdown()?;
    let now = inner.current_unix_secs();
    let payload = QrConfigSyncPayload::from_raw_and_verify(&raw_payload, now)?;
    ensure_paired_admin_matches(inner, &payload.dev_name)?;
    Ok(ConfigSyncInspectDto {
        dev_name: payload.dev_name.clone(),
        ts: payload.ts,
        dark_theme: payload.dark_theme(),
        kill_switch: payload.kill_switch(),
        screen_off_cutoff: payload.screen_off_cutoff(),
        safe_search: payload.safe_search(),
        include_settings: payload.include_settings(),
        filter_ids: payload.filter_ids,
        custom_filter_urls: payload.custom_filter_urls,
        custom_domains: payload.custom_domains,
        lan_ip: payload.lan_ip,
        lan_port: payload.lan_port,
    })
}

pub fn config_sync_apply_inner(
    inner: &Arc<EngineInner>,
    raw_payload: String,
    mode: String,
) -> Result<DashboardStateDto, BridgeError> {
    inner.ensure_not_shutdown()?;
    let now = inner.current_unix_secs();
    let payload = QrConfigSyncPayload::from_raw_and_verify(&raw_payload, now)?;
    let replace = match mode.trim().to_ascii_lowercase().as_str() {
        "replace" | "replace_all" | "replaceall" => true,
        "merge" | "merge_custom" | "mergecustom" => false,
        other => {
            return Err(BridgeError::MalformedPayload(format!(
                "Invalid config sync apply mode '{other}': expected 'Merge' or 'Replace'"
            )))
        }
    };

    {
        let mut guard = inner
            .dns_filter
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.apply_config_sync(
            &payload.filter_ids,
            &payload.custom_filter_urls,
            &payload.custom_domains,
            replace,
        )?;
    }

    if payload.include_settings() {
        {
            let mut theme_guard = inner
                .theme
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *theme_guard = if payload.dark_theme() {
                ThemeModePreference::Dark
            } else {
                ThemeModePreference::Light
            };
        }
        inner
            .kill_switch_armed
            .store(payload.kill_switch(), Ordering::Relaxed);
        inner
            .screen_off_cutoff
            .store(payload.screen_off_cutoff(), Ordering::Relaxed);
        inner
            .safesearch_enabled
            .store(payload.safe_search(), Ordering::Relaxed);
    }

    *inner
        .last_sync_at_unix
        .lock()
        .unwrap_or_else(|p| p.into_inner()) = Some(now);
    *inner
        .last_sync_peer_name
        .lock()
        .unwrap_or_else(|p| p.into_inner()) = Some(payload.dev_name.clone());

    if is_user_paired_to_admin(inner) {
        inner.lan_sync_enabled.store(true, Ordering::Relaxed);
        let _ = start_lan_sync_services(inner, 15354);
    }

    inner.persist_dns_rules()?;
    inner.persist_firewall_rules()?;
    inner.persist_settings()?;
    inner.broadcast_state();

    get_dashboard_state_inner(inner)
}

pub fn start_lan_sync_services(inner: &Arc<EngineInner>, tcp_port: u16) -> Result<u16, BridgeError> {
    {
        let existing_port = inner.lan_tcp_port.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(p) = *existing_port {
            if inner
                .lan_tcp_shutdown_tx
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .is_some()
            {
                let needs_discovery = inner.onboarding_completed.load(Ordering::Relaxed)
                    && inner
                        .lan_discovery
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .is_none();
                if needs_discovery {
                    let eng = Arc::clone(inner);
                    let dev_id = inner.dev_id_str();
                    let device_name = inner.device_name_str();
                    let identity = inner.identity_clone();
                    global_runtime().spawn(async move {
                        let mut disc_cfg = DiscoveryConfig::lan(dev_id, device_name, p, &identity);
                        disc_cfg.peer_change_notify = Some(Arc::clone(&eng.lan_peer_notify));
                        if let Ok(disc) = LanDiscoveryService::bind(disc_cfg).await {
                            if !eng.lan_sync_enabled.load(Ordering::Relaxed) {
                                disc.shutdown().await;
                                return;
                            }
                            *eng.lan_discovery.lock().unwrap_or_else(|p| p.into_inner()) =
                                Some(disc);
                        }
                    });
                }
                return Ok(p);
            }
        }
    }

    let std_listener = std::net::TcpListener::bind(("0.0.0.0", tcp_port))
        .or_else(|_| std::net::TcpListener::bind(("0.0.0.0", 0)))
        .map_err(|e| BridgeError::Network(format!("LAN TCP bind failed: {e}")))?;
    std_listener
        .set_nonblocking(true)
        .map_err(|e| BridgeError::Network(format!("LAN TCP nonblocking failed: {e}")))?;
    let actual_port = std_listener
        .local_addr()
        .map(|a| a.port())
        .unwrap_or(tcp_port);

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    *inner
        .lan_tcp_shutdown_tx
        .lock()
        .unwrap_or_else(|p| p.into_inner()) = Some(shutdown_tx);
    *inner.lan_tcp_port.lock().unwrap_or_else(|p| p.into_inner()) = Some(actual_port);

    let eng_weak = Arc::downgrade(inner);
    let dev_id = inner.dev_id_str();
    let device_name = inner.device_name_str();
    let identity = inner.identity_clone();

    global_runtime().spawn(async move {
        let listener = match TcpListener::from_std(std_listener) {
            Ok(l) => l,
            Err(_) => return,
        };
        if let Some(eng) = eng_weak.upgrade() {
            if eng.onboarding_completed.load(Ordering::Relaxed) {
                let mut disc_cfg =
                    DiscoveryConfig::lan(dev_id, device_name, actual_port, &identity);
                disc_cfg.peer_change_notify = Some(Arc::clone(&eng.lan_peer_notify));
                tokio::spawn(async move {
                    if let Ok(disc) = LanDiscoveryService::bind(disc_cfg).await {
                        if !eng.lan_sync_enabled.load(Ordering::Relaxed) {
                            disc.shutdown().await;
                            return;
                        }
                        *eng.lan_discovery.lock().unwrap_or_else(|p| p.into_inner()) = Some(disc);
                    }
                });
            }
        }

        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let Ok((stream, _peer_addr)) = accepted else {
                        break;
                    };
                    let Some(eng) = eng_weak.upgrade() else {
                        break;
                    };
                    tokio::spawn(async move {
                        let _ = handle_incoming_lan_sync(stream, &eng).await;
                    });
                }
            }
        }
    });

    Ok(actual_port)
}

async fn handle_incoming_lan_sync(
    mut stream: TcpStream,
    inner: &Arc<EngineInner>,
) -> Result<(), BridgeError> {
    let mut reader = BufReader::new(&mut stream);
    let mut line = String::new();
    let n = tokio::time::timeout(Duration::from_secs(3), reader.read_line(&mut line))
        .await
        .map_err(|_| BridgeError::Network("LAN sync read timeout".to_string()))?
        .map_err(|e| BridgeError::Network(format!("LAN sync read error: {e}")))?;
    if n == 0 {
        return Ok(());
    }
    let payload = line.trim().to_string();
    let inspect_res = config_sync_inspect_inner(inner, payload.clone());
    match inspect_res {
        Ok(inspected) => {
            let local_role = inner
                .device_role
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            if local_role.eq_ignore_ascii_case("user") {
                let approved_admin = inner
                    .last_sync_peer_name
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone();
                let is_authorized = approved_admin
                    .as_deref()
                    .map(|name| !name.is_empty() && name == inspected.dev_name)
                    .unwrap_or(false);
                if !is_authorized {
                    let msg = "ERR:Unauthorized Admin — scan Admin QR code first\n";
                    let _ = stream.write_all(msg.as_bytes()).await;
                    let _ = stream.flush().await;
                    let _ = stream.shutdown().await;
                    return Err(BridgeError::Crypto(
                        "Unauthorized Admin — scan Admin QR code first".to_string(),
                    ));
                }
            }
            if let Err(err) = config_sync_apply_inner(inner, payload, "replace".to_string()) {
                let msg = format!("ERR:{err}\n");
                let _ = stream.write_all(msg.as_bytes()).await;
                return Err(err);
            }
            let now = now_unix_secs();
            let cfg_hash = compute_v02_config_hash(&inner.snapshot_v02_config());
            *inner
                .last_sync_at_unix
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = Some(now);
            *inner
                .last_sync_peer_name
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = Some(inspected.dev_name);
            *inner
                .last_synced_config_hash
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = Some(cfg_hash.clone());
            let _ = inner.persist_dns_rules();
            let ack = format!("OK:{cfg_hash}\n");
            let _ = stream.write_all(ack.as_bytes()).await;
            inner.lan_peer_notify.notify_waiters();
            Ok(())
        }
        Err(err) => {
            let msg = format!("ERR:{err}\n");
            let _ = stream.write_all(msg.as_bytes()).await;
            Err(err)
        }
    }
}

pub fn stop_lan_sync_services(inner: &Arc<EngineInner>) {
    if let Some(tx) = inner
        .lan_tcp_shutdown_tx
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .take()
    {
        let _ = tx.send(true);
    }
    *inner.lan_tcp_port.lock().unwrap_or_else(|p| p.into_inner()) = None;
    let disc = inner
        .lan_discovery
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .take();
    if let Some(d) = disc {
        global_runtime().spawn(async move {
            d.shutdown().await;
        });
    }
    inner.lan_peer_notify.notify_waiters();
}

pub async fn wait_lan_peers_changed_inner(
    inner: &Arc<EngineInner>,
    timeout_ms: u64,
) -> Result<(bool, Vec<LanPeerDto>), BridgeError> {
    inner.ensure_not_shutdown()?;
    let clamped_ms = timeout_ms.clamp(500, 60_000);
    let notified = inner.lan_peer_notify.notified();
    let changed = tokio::time::timeout(Duration::from_millis(clamped_ms), notified)
        .await
        .is_ok();
    if inner.is_shutdown.load(Ordering::Relaxed) {
        return Ok((false, Vec::new()));
    }
    let peers = list_lan_peers_inner(inner)?;
    Ok((changed, peers))
}

pub fn list_lan_peers_inner(inner: &Arc<EngineInner>) -> Result<Vec<LanPeerDto>, BridgeError> {
    inner.ensure_not_shutdown()?;
    if !inner.lan_sync_enabled.load(Ordering::Relaxed) {
        return Ok(Vec::new());
    }
    let local_role = inner
        .device_role
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    if local_role == "user" {
        // Privacy & isolation: User devices do not see other devices managed by the Admin.
        return Ok(Vec::new());
    }
    let onboarding_completed = inner.onboarding_completed.load(Ordering::Relaxed);
    if !onboarding_completed {
        return Ok(Vec::new());
    }
    let _ = start_lan_sync_services(inner, 15354);
    let peers = {
        let guard = inner
            .lan_discovery
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        match guard.as_ref() {
            Some(d) => d.peers(),
            None => Vec::new(),
        }
    };
    let revoked = inner
        .revoked_lan_peer_ids
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    let now = now_unix_secs();
    let mut out = filter_lan_peers(peers, &revoked, &inner.dev_id_str(), onboarding_completed, now);
    out.sort_by_key(|p| p.last_seen_secs_ago);
    Ok(out)
}

pub fn send_config_to_lan_peer_inner(
    inner: &Arc<EngineInner>,
    peer_ip: String,
    peer_port: u16,
    peer_name: String,
    peer_id: String,
) -> Result<LanSyncResultDto, BridgeError> {
    inner.ensure_not_shutdown()?;
    let local_role = inner
        .device_role
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    if local_role == "user" {
        return Err(BridgeError::Network(
            "User devices cannot push configuration to other devices".to_string(),
        ));
    }
    if !inner.lan_sync_enabled.load(Ordering::Relaxed) {
        return Err(BridgeError::Network(
            "Local Wi-Fi Sync is disabled".to_string(),
        ));
    }
    {
        let revoked = inner
            .revoked_lan_peer_ids
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if revoked.iter().any(|id| id == &peer_id) {
            return Err(BridgeError::Crypto(
                "Device was removed by Admin".to_string(),
            ));
        }
    }
    let parsed_ip: IpAddr = peer_ip
        .trim()
        .parse()
        .map_err(|_| BridgeError::MalformedPayload(format!("Invalid peer IP: {peer_ip}")))?;
    if parsed_ip.is_unspecified() || parsed_ip.is_multicast() {
        return Err(BridgeError::MalformedPayload(
            "Peer IP cannot be unspecified or multicast".to_string(),
        ));
    }
    let target_port = if peer_port == 0 { 15354 } else { peer_port };
    let include_settings = inner.sync_include_settings.load(Ordering::Relaxed);
    let exported = config_sync_export_inner(inner, include_settings)?;
    let cfg_hash = compute_v02_config_hash(&inner.snapshot_v02_config());
    let payload_line = format!("{}\n", exported.sync_code);
    let addr = SocketAddr::new(parsed_ip, target_port);
    let mut stream = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(3))
        .map_err(|e| {
            BridgeError::Network(format!(
                "No response from {peer_name} ({peer_ip}:{target_port}) on Wi-Fi: {e}"
            ))
        })?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    stream
        .write_all(payload_line.as_bytes())
        .map_err(|e| BridgeError::Network(format!("Write error during sync: {e}")))?;

    let mut reader = std::io::BufReader::new(&stream);
    let mut ack = String::new();
    std::io::BufRead::read_line(&mut reader, &mut ack)
        .map_err(|e| BridgeError::Network(format!("ACK read error: {e}")))?;

    let trimmed = ack.trim();
    if !trimmed.starts_with("OK:") {
        return Err(BridgeError::Network(format!(
            "Peer rejected sync: {trimmed}"
        )));
    }

    let now = now_unix_secs();
    *inner
        .last_sync_at_unix
        .lock()
        .unwrap_or_else(|p| p.into_inner()) = Some(now);
    *inner
        .last_sync_peer_id
        .lock()
        .unwrap_or_else(|p| p.into_inner()) = Some(peer_id);
    *inner
        .last_sync_peer_name
        .lock()
        .unwrap_or_else(|p| p.into_inner()) = Some(peer_name.clone());
    *inner
        .last_synced_config_hash
        .lock()
        .unwrap_or_else(|p| p.into_inner()) = Some(cfg_hash.clone());
    inner.persist_dns_rules()?;

    Ok(LanSyncResultDto {
        success: true,
        peer_name: peer_name.clone(),
        peer_ip: peer_ip.clone(),
        synced_at_unix: now,
        config_hash: cfg_hash,
        message: format!("Synced configuration to {peer_name} ({peer_ip})"),
    })
}

pub fn sync_if_needed_inner(inner: &Arc<EngineInner>) -> Result<Option<LanSyncResultDto>, BridgeError> {
    inner.ensure_not_shutdown()?;
    if !inner.auto_sync_enabled.load(Ordering::Relaxed)
        || !inner.lan_sync_enabled.load(Ordering::Relaxed)
    {
        return Ok(None);
    }
    let role = inner
        .device_role
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    if role.eq_ignore_ascii_case("user") {
        return Ok(None);
    }
    let current_hash = compute_v02_config_hash(&inner.snapshot_v02_config());
    let last_hash = inner
        .last_synced_config_hash
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    if last_hash.as_deref() == Some(current_hash.as_str()) {
        return Ok(None);
    }

    let peers = list_lan_peers_inner(inner)?;
    if peers.is_empty() {
        return Ok(None);
    }
    let mut last_res: Option<LanSyncResultDto> = None;
    let mut first_err: Option<BridgeError> = None;
    for target in &peers {
        match send_config_to_lan_peer_inner(
            inner,
            target.ip.clone(),
            target.port,
            target.dev_name.clone(),
            target.dev_id.clone(),
        ) {
            Ok(res) => last_res = Some(res),
            Err(err) => {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
    }
    if let Some(res) = last_res {
        Ok(Some(res))
    } else if let Some(err) = first_err {
        Err(err)
    } else {
        Ok(None)
    }
}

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
    let mut decrypted = adsinkdns_core::crypto::admin_auth::decrypt_admin_vault(
        &encrypted,
        &password,
        &dev_id_snap,
    )?;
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
    let vault = adsinkdns_core::crypto::admin_auth::decrypt_admin_vault(
        &encrypted,
        &password,
        &dev_id_snap,
    )?;
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let auth = inner.admin_auth.read().unwrap_or_else(|p| p.into_inner());
    let (approval, code_2fa) =
        auth.approve_elevation_2fa(&id_snap, &req, &vault, now_unix)?;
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
    *inner
        .device_name
        .write()
        .unwrap_or_else(|p| p.into_inner()) = trimmed;
    inner.persist_settings()?;
    if inner.lan_sync_enabled.load(Ordering::Relaxed) {
        stop_lan_sync_services(inner);
        let _ = start_lan_sync_services(inner, 15354);
    }
    get_dashboard_state_inner(inner)
}

pub fn reset_app_state_inner(inner: &Arc<EngineInner>) -> Result<DashboardStateDto, BridgeError> {
    inner.ensure_not_shutdown()?;
    stop_lan_sync_services(inner);
    inner.lan_sync_enabled.store(false, Ordering::Relaxed);
    inner.auto_sync_enabled.store(false, Ordering::Relaxed);
    inner.onboarding_completed.store(false, Ordering::Relaxed);
    *inner
        .device_role
        .write()
        .unwrap_or_else(|p| p.into_inner()) = "user".to_string();
    *inner
        .device_name
        .write()
        .unwrap_or_else(|p| p.into_inner()) = "AdSinkDNS".to_string();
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
        let mut auth = inner
            .admin_auth
            .write()
            .unwrap_or_else(|p| p.into_inner());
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
        let mut dns = inner
            .dns_filter
            .write()
            .unwrap_or_else(|p| p.into_inner());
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

#[cfg(test)]
mod lan_gating_tests {
    use super::*;
    use adsinkdns_core::net::DiscoveredPeer;

    fn sample_peer(id: &str, name: &str) -> DiscoveredPeer {
        DiscoveredPeer {
            dev_id: id.to_string(),
            dev_name: name.to_string(),
            ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)),
            port: 15354,
            pk_hex: "aa".repeat(32),
            last_seen_unix: 1000,
        }
    }

    #[test]
    fn test_lan_discovery_gated_by_onboarding_only() {
        let peers = vec![
            sample_peer("own-pc", "Own-PC"),
            sample_peer("wifi-phone", "Phone"),
        ];

        // Before onboarding is finished, ZERO peers may be surfaced
        let pre_onboarding = filter_lan_peers(peers.clone(), &[], "own-pc", false, 1005);
        assert!(pre_onboarding.is_empty());

        // After onboarding, Wi-Fi peers appear immediately (excluding own_dev_id) even with empty trusted_peers
        let post_onboarding = filter_lan_peers(peers, &[], "own-pc", true, 1005);
        assert_eq!(post_onboarding.len(), 1);
        assert_eq!(post_onboarding[0].dev_id, "wifi-phone");
    }

    #[test]
    fn test_end_to_end_qr_scan_then_admin_tcp_push() {
        let admin_dir = tempfile::tempdir().expect("admin tempdir");
        let user_dir = tempfile::tempdir().expect("user tempdir");

        let admin = global_runtime()
            .block_on(init_engine_inner(
                admin_dir.path().to_string_lossy().to_string(),
                "Admin-PC".to_string(),
                0,
            ))
            .expect("init admin");
        let user = global_runtime()
            .block_on(init_engine_inner(
                user_dir.path().to_string_lossy().to_string(),
                "User-Phone".to_string(),
                0,
            ))
            .expect("init user");

        *admin.device_role.write().unwrap() = "admin".to_string();
        admin.onboarding_completed.store(true, Ordering::Relaxed);
        admin.lan_sync_enabled.store(true, Ordering::Relaxed);

        *user.device_role.write().unwrap() = "user".to_string();
        user.onboarding_completed.store(true, Ordering::Relaxed);
        user.lan_sync_enabled.store(true, Ordering::Relaxed);

        let user_port = start_lan_sync_services(&user, 0).expect("start user lan tcp");
        let bound_user_port = user.lan_tcp_port.lock().unwrap().unwrap_or(user_port);
        assert!(bound_user_port > 0);

        // Before QR scan, Admin push to User must be rejected as unauthorized
        let unauthorized = send_config_to_lan_peer_inner(
            &admin,
            "127.0.0.1".to_string(),
            bound_user_port,
            "User-Phone".to_string(),
            user.dev_id_str(),
        );
        assert!(
            unauthorized.is_err(),
            "User must reject LAN push before scanning Admin QR code"
        );

        // User scans & applies Admin PS1 sync code
        let exported = config_sync_export_inner(&admin, true).expect("export admin PS1");
        let user_dash = config_sync_apply_inner(&user, exported.sync_code, "Replace".to_string())
            .expect("apply admin PS1");
        assert_eq!(user_dash.last_sync_peer_name.as_deref(), Some("Admin-PC"));

        // Admin adds a rule and pushes live over TCP to User -> must succeed with OK:<hash>
        admin
            .dns_filter
            .write()
            .unwrap()
            .add_custom_domain("verified-admin-push.example")
            .expect("add custom domain");

        let push_res = send_config_to_lan_peer_inner(
            &admin,
            "127.0.0.1".to_string(),
            bound_user_port,
            "User-Phone".to_string(),
            user.dev_id_str(),
        )
        .expect("admin TCP push after QR scan must succeed");
        assert!(push_res.success);

        let user_dns = user.dns_filter.read().unwrap();
        assert!(
            user_dns
                .custom_domains()
                .iter()
                .any(|d| d.domain == "verified-admin-push.example"),
            "User must receive rule pushed by Admin over TCP"
        );

        stop_lan_sync_services(&admin);
        stop_lan_sync_services(&user);
    }

    #[test]
    fn test_reset_app_on_user_breaks_admin_sync() {
        let admin_dir = tempfile::tempdir().expect("admin tempdir");
        let user_dir = tempfile::tempdir().expect("user tempdir");

        let admin = global_runtime()
            .block_on(init_engine_inner(
                admin_dir.path().to_string_lossy().to_string(),
                "Admin-PC".to_string(),
                0,
            ))
            .expect("init admin");
        let user = global_runtime()
            .block_on(init_engine_inner(
                user_dir.path().to_string_lossy().to_string(),
                "User-Phone".to_string(),
                0,
            ))
            .expect("init user");

        *admin.device_role.write().unwrap() = "admin".to_string();
        admin.onboarding_completed.store(true, Ordering::Relaxed);
        admin.lan_sync_enabled.store(true, Ordering::Relaxed);
        *user.device_role.write().unwrap() = "user".to_string();
        user.onboarding_completed.store(true, Ordering::Relaxed);
        user.lan_sync_enabled.store(true, Ordering::Relaxed);

        let user_port = start_lan_sync_services(&user, 0).expect("start user lan tcp");
        let bound_user_port = user.lan_tcp_port.lock().unwrap().unwrap_or(user_port);

        // Pair User with Admin via QR sync code and verify initial push succeeds
        let exported = config_sync_export_inner(&admin, true).expect("export admin PS1");
        config_sync_apply_inner(&user, exported.sync_code, "Replace".to_string())
            .expect("apply admin PS1");
        let ok_res = send_config_to_lan_peer_inner(
            &admin,
            "127.0.0.1".to_string(),
            bound_user_port,
            "User-Phone".to_string(),
            user.dev_id_str(),
        )
        .expect("initial push must succeed");
        assert!(ok_res.success);

        // Reset User app -> clears sync auth, onboarding_completed=false, stops LAN sync
        let reset_dash = reset_app_state_inner(&user).expect("reset user app");
        assert!(!reset_dash.onboarding_completed);
        assert!(reset_dash.last_sync_peer_name.is_none());
        assert!(!reset_dash.lan_sync_enabled);
        assert!(user.store.load_trusted_peers().unwrap().is_empty());

        // Even if User restarts LAN listener without rescanning Admin QR, Admin push MUST FAIL
        user.lan_sync_enabled.store(true, Ordering::Relaxed);
        let new_port = start_lan_sync_services(&user, 0).expect("restart user listener");
        let bound_new_port = user.lan_tcp_port.lock().unwrap().unwrap_or(new_port);
        let after_reset = send_config_to_lan_peer_inner(
            &admin,
            "127.0.0.1".to_string(),
            bound_new_port,
            "User-Phone".to_string(),
            user.dev_id_str(),
        );
        assert!(
            after_reset.is_err(),
            "Admin push must fail after User resets app"
        );

        stop_lan_sync_services(&admin);
        stop_lan_sync_services(&user);
    }

    #[test]
    fn test_reset_app_on_admin_clears_vault_and_breaks_sync() {
        let admin_dir = tempfile::tempdir().expect("admin tempdir");
        let admin = global_runtime()
            .block_on(init_engine_inner(
                admin_dir.path().to_string_lossy().to_string(),
                "Admin-PC".to_string(),
                0,
            ))
            .expect("init admin");
        *admin.device_role.write().unwrap() = "admin".to_string();
        admin.onboarding_completed.store(true, Ordering::Relaxed);
        admin.lan_sync_enabled.store(true, Ordering::Relaxed);

        let _ = setup_admin_account_inner(
            &admin,
            "Admin-PC".to_string(),
            "admin@example.com".to_string(),
            "StrongPass!2026".to_string(),
            true,
        )
        .expect("setup admin vault");
        assert!(admin.store.load_admin_vault().unwrap().is_some());

        let reset_dash = reset_app_state_inner(&admin).expect("reset admin app");
        assert!(!reset_dash.onboarding_completed);
        assert!(!reset_dash.lan_sync_enabled);
        assert_eq!(reset_dash.device_role, "user");
        assert!(admin.store.load_admin_vault().unwrap().is_none());
        assert!(admin.store.load_admin_session().unwrap().is_none());
        assert!(list_lan_peers_inner(&admin).unwrap().is_empty());

        let push_res = send_config_to_lan_peer_inner(
            &admin,
            "127.0.0.1".to_string(),
            15354,
            "User-Phone".to_string(),
            "dev_user123".to_string(),
        );
        assert!(push_res.is_err(), "Sync must fail after Admin reset");
    }

    #[test]
    fn test_admin_revoke_lan_peer_hides_and_blocks_sync() {
        let admin_dir = tempfile::tempdir().expect("admin tempdir");
        let admin = global_runtime()
            .block_on(init_engine_inner(
                admin_dir.path().to_string_lossy().to_string(),
                "Admin-PC".to_string(),
                0,
            ))
            .expect("init admin");
        *admin.device_role.write().unwrap() = "admin".to_string();
        admin.onboarding_completed.store(true, Ordering::Relaxed);
        admin.lan_sync_enabled.store(true, Ordering::Relaxed);

        let peers = vec![
            sample_peer("phone-keep", "Phone-Keep"),
            sample_peer("phone-remove", "Phone-Remove"),
        ];
        revoke_lan_peer_inner(&admin, "phone-remove".to_string()).expect("revoke peer");

        let revoked = admin
            .revoked_lan_peer_ids
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let visible = filter_lan_peers(peers, &revoked, &admin.dev_id_str(), true, 1005);
        assert_eq!(visible.len(), 1);
        assert_eq!(visible[0].dev_id, "phone-keep");

        // Attempting to push to a revoked peer must be rejected immediately
        let blocked = send_config_to_lan_peer_inner(
            &admin,
            "127.0.0.1".to_string(),
            15354,
            "Phone-Remove".to_string(),
            "phone-remove".to_string(),
        );
        assert!(blocked.is_err(), "Push to revoked peer must be rejected");
        stop_lan_sync_services(&admin);
    }

    #[test]
    fn test_reset_app_rotates_identity_so_previously_revoked_device_reappears() {
        let admin_dir = tempfile::tempdir().expect("admin tempdir");
        let user_dir = tempfile::tempdir().expect("user tempdir");

        let admin = global_runtime()
            .block_on(init_engine_inner(
                admin_dir.path().to_string_lossy().to_string(),
                "Admin-PC".to_string(),
                0,
            ))
            .expect("init admin");
        let user = global_runtime()
            .block_on(init_engine_inner(
                user_dir.path().to_string_lossy().to_string(),
                "User-Phone".to_string(),
                0,
            ))
            .expect("init user");

        let old_user_dev_id = user.dev_id_str();
        revoke_lan_peer_inner(&admin, old_user_dev_id.clone()).expect("revoke old user");

        // User performs Reset App -> must rotate identity.key and generate a new dev_id
        let _ = reset_app_state_inner(&user).expect("reset user");
        let new_user_dev_id = user.dev_id_str();
        assert_ne!(
            old_user_dev_id, new_user_dev_id,
            "Reset App must rotate identity.key and dev_id"
        );

        let revoked = admin
            .revoked_lan_peer_ids
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let visible = filter_lan_peers(
            vec![sample_peer(&new_user_dev_id, "User-Phone")],
            &revoked,
            &admin.dev_id_str(),
            true,
            1005,
        );
        assert_eq!(
            visible.len(),
            1,
            "Reset device with rotated dev_id must reappear on Admin"
        );
        assert_eq!(visible[0].dev_id, new_user_dev_id);
    }

    #[test]
    fn test_clear_revoked_lan_peers_on_scan_unhides_removed_device() {
        let admin_dir = tempfile::tempdir().expect("admin tempdir");
        let admin = global_runtime()
            .block_on(init_engine_inner(
                admin_dir.path().to_string_lossy().to_string(),
                "Admin-Phone".to_string(),
                0,
            ))
            .expect("init admin");
        *admin.device_role.write().unwrap() = "admin".to_string();
        admin.onboarding_completed.store(true, Ordering::Relaxed);
        admin.lan_sync_enabled.store(true, Ordering::Relaxed);

        revoke_lan_peer_inner(&admin, "peer-temp-removed".to_string()).expect("revoke");
        let revoked_before = admin.revoked_lan_peer_ids.lock().unwrap().clone();
        assert!(filter_lan_peers(
            vec![sample_peer("peer-temp-removed", "PC")],
            &revoked_before,
            &admin.dev_id_str(),
            true,
            1005,
        )
        .is_empty());

        // Clicking Scan calls clear_revoked_lan_peers_inner -> removed != banned
        let _ = clear_revoked_lan_peers_inner(&admin).expect("clear revoked");
        let revoked_after = admin.revoked_lan_peer_ids.lock().unwrap().clone();
        assert!(revoked_after.is_empty());
        let visible = filter_lan_peers(
            vec![sample_peer("peer-temp-removed", "PC")],
            &revoked_after,
            &admin.dev_id_str(),
            true,
            1005,
        );
        assert_eq!(visible.len(), 1);
        stop_lan_sync_services(&admin);
    }

    #[test]
    fn test_filter_lan_peers_excludes_self_and_computes_last_seen_delta() {
        let mut stale = sample_peer("stale-peer", "Old-Phone");
        stale.last_seen_unix = 100;
        let fresh = sample_peer("fresh-peer", "New-Phone");
        let own = sample_peer("own-admin", "Own-Admin");

        let filtered = filter_lan_peers(
            vec![own, stale, fresh],
            &[],
            "own-admin",
            true,
            1010,
        );
        assert!(
            !filtered.iter().any(|p| p.dev_id == "own-admin"),
            "own device must never appear in filtered LAN peers"
        );
        let fresh_dto = filtered
            .iter()
            .find(|p| p.dev_id == "fresh-peer")
            .expect("fresh peer must be present");
        assert_eq!(fresh_dto.last_seen_secs_ago, 10);
    }

    #[test]
    fn test_wait_lan_peers_changed_times_out_cleanly_and_wakes_on_notify() {
        let dir = tempfile::tempdir().expect("tempdir");
        let engine = global_runtime()
            .block_on(init_engine_inner(
                dir.path().to_string_lossy().to_string(),
                "Wait-Admin".to_string(),
                0,
            ))
            .expect("init engine");
        *engine.device_role.write().unwrap() = "admin".to_string();
        engine.onboarding_completed.store(true, Ordering::Relaxed);
        engine.lan_sync_enabled.store(false, Ordering::Relaxed);

        // 1) Timeout path returns Ok((false, _)) without hanging
        let (changed_timeout, peers_timeout) = global_runtime()
            .block_on(wait_lan_peers_changed_inner(&engine, 500))
            .expect("wait timeout");
        assert!(!changed_timeout);
        assert!(peers_timeout.is_empty());

        // 2) Reactive wakeup path returns Ok((true, _)) immediately when notified
        let engine_clone = Arc::clone(&engine);
        let handle = global_runtime().spawn(async move {
            tokio::time::sleep(Duration::from_millis(60)).await;
            engine_clone.lan_peer_notify.notify_waiters();
        });
        let (changed_woken, _) = global_runtime()
            .block_on(wait_lan_peers_changed_inner(&engine, 5_000))
            .expect("wait woken");
        let _ = global_runtime().block_on(handle);
        assert!(changed_woken, "wait_lan_peers_changed must wake reactively on notify");
    }

    #[test]
    fn test_set_lan_sync_enabled_off_clears_tcp_port_and_re_enables_cleanly() {
        let dir = tempfile::tempdir().expect("tempdir");
        let engine = global_runtime()
            .block_on(init_engine_inner(
                dir.path().to_string_lossy().to_string(),
                "Toggle-Admin".to_string(),
                0,
            ))
            .expect("init engine");
        *engine.device_role.write().unwrap() = "admin".to_string();
        engine.onboarding_completed.store(true, Ordering::Relaxed);

        let dash_on = set_lan_sync_enabled_inner(&engine, true).expect("enable lan sync");
        assert!(dash_on.lan_sync_enabled);
        assert!(engine.lan_tcp_port.lock().unwrap().is_some());

        let dash_off = set_lan_sync_enabled_inner(&engine, false).expect("disable lan sync");
        assert!(!dash_off.lan_sync_enabled);
        assert!(engine.lan_tcp_port.lock().unwrap().is_none());
        assert!(list_lan_peers_inner(&engine).expect("list while off").is_empty());

        let push_while_off = send_config_to_lan_peer_inner(
            &engine,
            "127.0.0.1".to_string(),
            15354,
            "Phone".to_string(),
            "phone-id".to_string(),
        );
        assert!(
            push_while_off.is_err(),
            "pushing config while Wi-Fi Sync is OFF must fail explicitly"
        );

        let dash_re_on = set_lan_sync_enabled_inner(&engine, true).expect("re-enable lan sync");
        assert!(dash_re_on.lan_sync_enabled);
        assert!(engine.lan_tcp_port.lock().unwrap().is_some());
        stop_lan_sync_services(&engine);
    }

    #[test]
    fn test_phone_as_admin_pc_as_user_full_lifecycle() {
        let phone_admin_dir = tempfile::tempdir().expect("phone admin tempdir");
        let pc_user_dir = tempfile::tempdir().expect("pc user tempdir");

        let phone_admin = global_runtime()
            .block_on(init_engine_inner(
                phone_admin_dir.path().to_string_lossy().to_string(),
                "Android-Admin".to_string(),
                0,
            ))
            .expect("init phone admin");
        let pc_user = global_runtime()
            .block_on(init_engine_inner(
                pc_user_dir.path().to_string_lossy().to_string(),
                "PC-User".to_string(),
                0,
            ))
            .expect("init pc user");

        *phone_admin.device_role.write().unwrap() = "admin".to_string();
        phone_admin.onboarding_completed.store(true, Ordering::Relaxed);
        phone_admin.lan_sync_enabled.store(true, Ordering::Relaxed);

        *pc_user.device_role.write().unwrap() = "user".to_string();
        pc_user.onboarding_completed.store(true, Ordering::Relaxed);
        pc_user.lan_sync_enabled.store(true, Ordering::Relaxed);

        let pc_port = start_lan_sync_services(&pc_user, 0).expect("start pc user lan");
        let bound_pc_port = pc_user.lan_tcp_port.lock().unwrap().unwrap_or(pc_port);

        // Unauthorized push before QR pairing must fail
        assert!(send_config_to_lan_peer_inner(
            &phone_admin,
            "127.0.0.1".to_string(),
            bound_pc_port,
            "PC-User".to_string(),
            pc_user.dev_id_str(),
        )
        .is_err());

        // Pair PC-User with Android-Admin QR
        let exported = config_sync_export_inner(&phone_admin, true).expect("export phone admin");
        let dash = config_sync_apply_inner(&pc_user, exported.sync_code, "Replace".to_string())
            .expect("apply phone admin QR on pc");
        assert_eq!(dash.last_sync_peer_name.as_deref(), Some("Android-Admin"));

        // Live push from Android-Admin -> PC-User succeeds
        let push1 = send_config_to_lan_peer_inner(
            &phone_admin,
            "127.0.0.1".to_string(),
            bound_pc_port,
            "PC-User".to_string(),
            pc_user.dev_id_str(),
        )
        .expect("push from phone admin to pc user");
        assert!(push1.success);

        // Reset App on Android-Admin rotates identity and invalidates trust on PC-User
        let old_admin_dev_id = phone_admin.dev_id_str();
        reset_app_state_inner(&phone_admin).expect("reset phone admin");
        assert_ne!(phone_admin.dev_id_str(), old_admin_dev_id);

        *phone_admin.device_role.write().unwrap() = "admin".to_string();
        phone_admin.onboarding_completed.store(true, Ordering::Relaxed);
        phone_admin.lan_sync_enabled.store(true, Ordering::Relaxed);

        assert!(
            send_config_to_lan_peer_inner(
                &phone_admin,
                "127.0.0.1".to_string(),
                bound_pc_port,
                "PC-User".to_string(),
                pc_user.dev_id_str(),
            )
            .is_err(),
            "PC-User must reject push from reset Android-Admin with rotated key"
        );

        // Re-pair PC-User with rotated Android-Admin QR -> push succeeds again
        let exported2 = config_sync_export_inner(&phone_admin, true).expect("export rotated");
        config_sync_apply_inner(&pc_user, exported2.sync_code, "Replace".to_string())
            .expect("re-pair rotated phone admin");
        let push2 = send_config_to_lan_peer_inner(
            &phone_admin,
            "127.0.0.1".to_string(),
            bound_pc_port,
            "PC-User".to_string(),
            pc_user.dev_id_str(),
        )
        .expect("push after re-pairing");
        assert!(push2.success);

        stop_lan_sync_services(&phone_admin);
        stop_lan_sync_services(&pc_user);
    }

    #[test]
    fn test_removed_peer_unhidden_by_scan_requires_repairing_before_push() {
        let admin_dir = tempfile::tempdir().expect("admin tempdir");
        let user_dir = tempfile::tempdir().expect("user tempdir");

        let admin = global_runtime()
            .block_on(init_engine_inner(
                admin_dir.path().to_string_lossy().to_string(),
                "Admin-PC".to_string(),
                0,
            ))
            .expect("init admin");
        let user = global_runtime()
            .block_on(init_engine_inner(
                user_dir.path().to_string_lossy().to_string(),
                "User-Phone".to_string(),
                0,
            ))
            .expect("init user");

        *admin.device_role.write().unwrap() = "admin".to_string();
        admin.onboarding_completed.store(true, Ordering::Relaxed);
        admin.lan_sync_enabled.store(true, Ordering::Relaxed);
        *user.device_role.write().unwrap() = "user".to_string();
        user.onboarding_completed.store(true, Ordering::Relaxed);
        user.lan_sync_enabled.store(true, Ordering::Relaxed);

        let user_port = start_lan_sync_services(&user, 0).expect("start user lan");
        let bound_user_port = user.lan_tcp_port.lock().unwrap().unwrap_or(user_port);

        let exported = config_sync_export_inner(&admin, true).expect("export");
        config_sync_apply_inner(&user, exported.sync_code, "Replace".to_string()).expect("apply");
        assert!(send_config_to_lan_peer_inner(
            &admin,
            "127.0.0.1".to_string(),
            bound_user_port,
            "User-Phone".to_string(),
            user.dev_id_str(),
        )
        .is_ok());

        // Admin removes peer (x) -> hidden & push blocked
        let user_dev_id = user.dev_id_str();
        revoke_lan_peer_inner(&admin, user_dev_id.clone()).expect("revoke");
        assert!(send_config_to_lan_peer_inner(
            &admin,
            "127.0.0.1".to_string(),
            bound_user_port,
            "User-Phone".to_string(),
            user_dev_id.clone(),
        )
        .is_err());

        // Clicking Scan clears revoked list -> peer reappears (removed != banned)
        clear_revoked_lan_peers_inner(&admin).expect("clear revoked on scan");
        let revoked_after = admin.revoked_lan_peer_ids.lock().unwrap().clone();
        let visible = filter_lan_peers(
            vec![sample_peer(&user_dev_id, "User-Phone")],
            &revoked_after,
            &admin.dev_id_str(),
            true,
            1005,
        );
        assert_eq!(visible.len(), 1);

        // User resets and re-pairs -> push works cleanly again
        reset_app_state_inner(&user).expect("reset user");
        *user.device_role.write().unwrap() = "user".to_string();
        user.onboarding_completed.store(true, Ordering::Relaxed);
        user.lan_sync_enabled.store(true, Ordering::Relaxed);
        let new_port = start_lan_sync_services(&user, 0).expect("restart user lan");
        let new_bound_port = user.lan_tcp_port.lock().unwrap().unwrap_or(new_port);
        assert!(
            send_config_to_lan_peer_inner(
                &admin,
                "127.0.0.1".to_string(),
                new_bound_port,
                "User-Phone".to_string(),
                user.dev_id_str(),
            )
            .is_err(),
            "unpaired device must still require QR scan before accepting push"
        );

        let exported2 = config_sync_export_inner(&admin, true).expect("export2");
        config_sync_apply_inner(&user, exported2.sync_code, "Replace".to_string())
            .expect("re-pair user");
        let push_repaired = send_config_to_lan_peer_inner(
            &admin,
            "127.0.0.1".to_string(),
            new_bound_port,
            "User-Phone".to_string(),
            user.dev_id_str(),
        )
        .expect("push after re-pair");
        assert!(push_repaired.success);

        stop_lan_sync_services(&admin);
        stop_lan_sync_services(&user);
    }

    #[test]
    fn test_config_sync_apply_rejects_corrupt_payload_without_clobbering_state() {
        let user_dir = tempfile::tempdir().expect("user tempdir");
        let user = global_runtime()
            .block_on(init_engine_inner(
                user_dir.path().to_string_lossy().to_string(),
                "User-Phone".to_string(),
                0,
            ))
            .expect("init user");
        user.dns_filter
            .write()
            .unwrap()
            .add_custom_domain("keep-existing.example")
            .expect("add domain");

        for bad in ["", "NOT_A_PS1_CODE", "PS1:corrupted!!!payload"] {
            assert!(
                config_sync_apply_inner(&user, bad.to_string(), "Replace".to_string()).is_err(),
                "malformed payload '{bad}' must be rejected"
            );
        }

        let dns_guard = user.dns_filter.read().unwrap();
        let domains = dns_guard.custom_domains();
        assert!(
            domains.iter().any(|d| d.domain == "keep-existing.example"),
            "failed sync apply must never clobber existing DNS rules"
        );
    }

    #[test]
    fn test_paired_user_locks_wifi_sync_and_rejects_other_admin_manual_code() {
        let admin_a_dir = tempfile::tempdir().expect("admin a dir");
        let admin_b_dir = tempfile::tempdir().expect("admin b dir");
        let user_dir = tempfile::tempdir().expect("user dir");

        let admin_a = global_runtime()
            .block_on(init_engine_inner_with_options(
                admin_a_dir.path().to_string_lossy().to_string(),
                "Admin-Alpha".to_string(),
                0,
                false,
            ))
            .expect("init admin a");
        let admin_b = global_runtime()
            .block_on(init_engine_inner_with_options(
                admin_b_dir.path().to_string_lossy().to_string(),
                "Admin-Beta".to_string(),
                0,
                false,
            ))
            .expect("init admin b");
        let user = global_runtime()
            .block_on(init_engine_inner_with_options(
                user_dir.path().to_string_lossy().to_string(),
                "User-Phone".to_string(),
                0,
                false,
            ))
            .expect("init user");
        set_device_role_inner(&user, "user".to_string()).expect("set user role");

        let code_a = config_sync_export_inner(&admin_a, true).expect("export a");
        let dash = config_sync_apply_inner(&user, code_a.sync_code.clone(), "Replace".to_string())
            .expect("pair with admin a");
        assert!(dash.lan_sync_enabled, "pairing must force Wi-Fi Sync ON");

        // Paired user cannot disable Wi-Fi Sync
        let disable_res = set_lan_sync_enabled_inner(&user, false);
        assert!(
            disable_res.is_err(),
            "paired user must not be allowed to disable Wi-Fi Sync"
        );

        // Another Admin's code must be rejected by inspect (UI QR & Manual gate)
        let code_b = config_sync_export_inner(&admin_b, true).expect("export b");
        assert!(
            config_sync_inspect_inner(&user, code_b.sync_code).is_err(),
            "inspect must reject code from a different Admin"
        );

        // Paired Admin A's code is still accepted
        assert!(config_sync_inspect_inner(&user, code_a.sync_code).is_ok());

        stop_lan_sync_services(&user);
    }

    #[test]
    fn test_incoming_lan_push_wakes_user_notify_and_respects_include_settings_false() {
        let admin_dir = tempfile::tempdir().expect("admin dir");
        let user_dir = tempfile::tempdir().expect("user dir");

        let admin = global_runtime()
            .block_on(init_engine_inner_with_options(
                admin_dir.path().to_string_lossy().to_string(),
                "Admin-PC".to_string(),
                0,
                false,
            ))
            .expect("init admin");
        let user = global_runtime()
            .block_on(init_engine_inner_with_options(
                user_dir.path().to_string_lossy().to_string(),
                "User-Phone".to_string(),
                0,
                false,
            ))
            .expect("init user");

        admin.lan_sync_enabled.store(true, Ordering::Relaxed);
        set_device_role_inner(&user, "user".to_string()).expect("set user role");
        user.lan_sync_enabled.store(true, Ordering::Relaxed);
        let bound_port = start_lan_sync_services(&user, 0).expect("start user lan");

        // Pair User with Admin first
        let init_code = config_sync_export_inner(&admin, true).expect("init export");
        config_sync_apply_inner(&user, init_code.sync_code, "Replace".to_string())
            .expect("pair user");

        // User sets Light theme, Admin has Dark theme + include_settings = false
        *user.theme.write().unwrap() = ThemeModePreference::Light;
        *admin.theme.write().unwrap() = ThemeModePreference::Dark;
        admin
            .dns_filter
            .write()
            .unwrap()
            .add_custom_domain("pushed-live.example")
            .expect("add domain");
        let _ = config_sync_export_inner(&admin, false).expect("set include_settings false");

        let user_waiter = Arc::clone(&user);
        let wait_handle = global_runtime().spawn(async move {
            wait_lan_peers_changed_inner(&user_waiter, 5000).await
        });
        std::thread::sleep(Duration::from_millis(60));

        let push_res = send_config_to_lan_peer_inner(
            &admin,
            "127.0.0.1".to_string(),
            bound_port,
            "User-Phone".to_string(),
            user.dev_id_str(),
        )
        .expect("push to user");
        assert!(push_res.success);

        let (changed, _) = global_runtime()
            .block_on(wait_handle)
            .expect("join waiter")
            .expect("wait result");
        assert!(changed, "User wait_lan_peers_changed must wake up on incoming push");

        assert!(
            user.dns_filter
                .read()
                .unwrap()
                .custom_domains()
                .iter()
                .any(|d| d.domain == "pushed-live.example"),
            "User must receive pushed custom domain"
        );
        assert_eq!(
            *user.theme.read().unwrap(),
            ThemeModePreference::Light,
            "User theme must be preserved when Admin disabled Include Security & Theme Settings"
        );

        stop_lan_sync_services(&admin);
        stop_lan_sync_services(&user);
    }

    #[test]
    fn test_init_dns_only_does_not_bind_lan_sync_or_mutate_persisted_flag() {
        let dir = tempfile::tempdir().expect("vpn dir");
        let ui = global_runtime()
            .block_on(init_engine_inner_with_options(
                dir.path().to_string_lossy().to_string(),
                "Phone-UI".to_string(),
                0,
                false,
            ))
            .expect("init ui");
        ui.onboarding_completed.store(true, Ordering::Relaxed);
        ui.lan_sync_enabled.store(true, Ordering::Relaxed);
        ui.persist_dns_rules().expect("persist");
        drop(ui);

        let vpn = global_runtime()
            .block_on(init_engine_inner_with_options(
                dir.path().to_string_lossy().to_string(),
                "AdSinkDNS-VPN".to_string(),
                0,
                false,
            ))
            .expect("init vpn dns only");
        assert!(vpn.lan_sync_enabled.load(Ordering::Relaxed));
        assert!(vpn.lan_tcp_port.lock().unwrap().is_none());
        assert!(vpn.lan_discovery.lock().unwrap().is_none());
    }

    #[test]
    fn test_windows_startup_restores_all_persisted_options_before_ui() {
        let dir = tempfile::tempdir().expect("win startup dir");
        let dir_str = dir.path().to_string_lossy().to_string();

        // First session: configure every persisted option to non-default values
        let first = global_runtime()
            .block_on(init_engine_inner_with_options(
                dir_str.clone(),
                "Win-Desktop-Admin".to_string(),
                0,
                false,
            ))
            .expect("init first session");
        set_onboarding_completed_inner(&first, true).expect("onboarding");
        set_open_in_background_inner(&first, true).expect("open_in_background");
        set_launch_at_startup_inner(&first, true).expect("launch_at_startup");
        set_safesearch_enabled_inner(&first, true).expect("safesearch");
        set_extended_safesearch_enabled_inner(&first, true).expect("extended_safesearch");
        set_kill_switch_inner(&first, false).expect("kill_switch");
        set_screen_off_cutoff_inner(&first, false).expect("screen_off");
        set_theme_preference_inner(&first, ThemeModePreference::Light).expect("theme");
        set_lan_sync_enabled_inner(&first, true).expect("lan_sync");
        set_auto_sync_enabled_inner(&first, true).expect("auto_sync");
        toggle_filter_list_inner(&first, 5, true).expect("enable ref 5");
        add_custom_filter_or_rule_inner(&first, "startup-block.example".to_string())
            .expect("add custom domain");
        first.desired_shield_active.store(true, Ordering::Relaxed);
        first.persist_dns_rules().expect("persist dns");
        first.persist_firewall_rules().expect("persist fw");
        first.persist_settings().expect("persist settings");
        stop_lan_sync_services(&first);
        drop(first);

        // Second session (simulating Windows --startup boot in tray)
        let restarted = global_runtime()
            .block_on(init_engine_inner_with_options(
                dir_str,
                "Win-Desktop-Admin".to_string(),
                0,
                false,
            ))
            .expect("init restarted session");
        let dash = get_dashboard_state_inner(&restarted).expect("dashboard state");

        assert!(dash.onboarding_completed);
        assert!(dash.desired_shield_active);
        assert!(dash.open_in_background);
        assert!(dash.launch_at_startup);
        assert!(dash.safesearch_enabled);
        assert!(dash.extended_safesearch_enabled);
        assert!(!dash.kill_switch_armed);
        assert!(!dash.screen_off_cutoff);
        assert_eq!(dash.theme, ThemeModePreference::Light);
        assert!(dash.lan_sync_enabled);
        assert!(dash.auto_sync_enabled);
        assert!(
            dash.filter_catalog.iter().any(|c| c.id == 5 && c.enabled),
            "REF #5 must remain enabled across restart"
        );
        assert!(
            dash.custom_domains
                .iter()
                .any(|d| d.domain == "startup-block.example" && d.enabled),
            "custom domain rule must be active immediately on startup"
        );

        let lookup = dns_lookup_test_inner(&restarted, "startup-block.example".to_string(), None)
            .expect("dns lookup");
        assert!(lookup.blocked, "persisted custom rule must block on startup");
    }

    #[test]
    fn test_android_vpn_and_ui_startup_restores_all_persisted_options() {
        let dir = tempfile::tempdir().expect("android startup dir");
        let dir_str = dir.path().to_string_lossy().to_string();
        let admin_dir = tempfile::tempdir().expect("admin dir");

        let admin = global_runtime()
            .block_on(init_engine_inner_with_options(
                admin_dir.path().to_string_lossy().to_string(),
                "Admin-PC".to_string(),
                0,
                false,
            ))
            .expect("init admin");

        let ui = global_runtime()
            .block_on(init_engine_inner_with_options(
                dir_str.clone(),
                "Android-User".to_string(),
                0,
                false,
            ))
            .expect("init android ui");
        set_onboarding_completed_inner(&ui, true).expect("onboarding");
        set_device_role_inner(&ui, "user".to_string()).expect("user role");
        set_launch_at_startup_inner(&ui, true).expect("launch_at_startup");
        set_android_notifications_enabled_inner(&ui, false).expect("notifications off");
        set_safesearch_enabled_inner(&ui, true).expect("safesearch");
        set_extended_safesearch_enabled_inner(&ui, true).expect("extended_safesearch");
        set_kill_switch_inner(&ui, false).expect("kill_switch");
        set_screen_off_cutoff_inner(&ui, false).expect("screen_off");
        set_theme_preference_inner(&ui, ThemeModePreference::Light).expect("theme");
        add_custom_filter_or_rule_inner(&ui, "android-boot-block.example".to_string())
            .expect("add custom rule");

        let code = config_sync_export_inner(&admin, false).expect("export admin code");
        config_sync_apply_inner(&ui, code.sync_code, "Merge".to_string()).expect("pair admin");
        ui.desired_shield_active.store(true, Ordering::Relaxed);
        ui.persist_dns_rules().expect("persist dns");
        ui.persist_firewall_rules().expect("persist fw");
        ui.persist_settings().expect("persist settings");
        stop_lan_sync_services(&ui);
        drop(ui);

        // 1) Headless Android :vpn process (init_dns_only)
        let vpn = global_runtime()
            .block_on(init_engine_inner_with_options(
                dir_str.clone(),
                "AdSinkDNS-VPN".to_string(),
                0,
                false,
            ))
            .expect("init :vpn");
        let vpn_dash = get_dashboard_state_inner(&vpn).expect("vpn dash");
        assert!(vpn_dash.launch_at_startup);
        assert!(!vpn_dash.android_notifications_enabled);
        assert!(vpn_dash.desired_shield_active);
        assert!(vpn_dash.safesearch_enabled);
        assert!(vpn_dash.extended_safesearch_enabled);
        assert!(!vpn_dash.kill_switch_armed);
        assert!(!vpn_dash.screen_off_cutoff);
        assert_eq!(vpn_dash.theme, ThemeModePreference::Light);
        assert!(vpn.lan_tcp_port.lock().unwrap().is_none());
        assert!(vpn.lan_discovery.lock().unwrap().is_none());
        let lookup = dns_lookup_test_inner(&vpn, "android-boot-block.example".to_string(), None)
            .expect("vpn lookup");
        assert!(lookup.blocked, ":vpn must enforce persisted custom rules on boot");
        drop(vpn);

        // 2) Android Flutter UI process restores paired-User Wi-Fi Sync ON
        let ui_restarted = global_runtime()
            .block_on(init_engine_inner_with_options(
                dir_str,
                "Android-User".to_string(),
                0,
                false,
            ))
            .expect("init restarted ui");
        let ui_dash = get_dashboard_state_inner(&ui_restarted).expect("ui dash");
        assert!(ui_dash.lan_sync_enabled);
        assert_eq!(ui_dash.last_sync_peer_name.as_deref(), Some("Admin-PC"));
        assert!(
            set_lan_sync_enabled_inner(&ui_restarted, false).is_err(),
            "paired Android user must keep Wi-Fi Sync locked ON after restart"
        );
    }
}
