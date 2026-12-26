use std::fmt;

use serde::{Deserialize, Serialize};

use adsinkdns_core::Error as CoreError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProtectionStatus {
    Idle,
    Connecting,
    Active,
    Paused,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThemeModePreference {
    Dark,
    Light,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetworkInterfaceType {
    UnmeteredWifi,
    MeteredCellular,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BridgeError {
    Crypto(String),
    AuthMismatch(String),
    TokenExpired(String),
    MalformedPayload(String),
    Io(String),
    Network(String),
    FirewallBlocked(String),
    Storage(String),
    RateLimited(String),
}

impl fmt::Display for BridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Crypto(msg) => write!(f, "Crypto: {msg}"),
            Self::AuthMismatch(msg) => write!(f, "AuthMismatch: {msg}"),
            Self::TokenExpired(msg) => write!(f, "TokenExpired: {msg}"),
            Self::MalformedPayload(msg) => write!(f, "MalformedPayload: {msg}"),
            Self::Io(msg) => write!(f, "Io: {msg}"),
            Self::Network(msg) => write!(f, "Network: {msg}"),
            Self::FirewallBlocked(msg) => write!(f, "FirewallBlocked: {msg}"),
            Self::Storage(msg) => write!(f, "Storage: {msg}"),
            Self::RateLimited(msg) => write!(f, "RateLimited: {msg}"),
        }
    }
}

impl std::error::Error for BridgeError {}

impl From<CoreError> for BridgeError {
    fn from(err: CoreError) -> Self {
        match err {
            CoreError::Crypto(msg) => Self::Crypto(msg),
            CoreError::AuthMismatch { expected, actual } => {
                Self::AuthMismatch(format!("expected {expected}, got {actual}"))
            }
            CoreError::TokenExpired(msg) => Self::TokenExpired(msg),
            CoreError::MalformedPayload(msg) => Self::MalformedPayload(msg),
            CoreError::Io(io_err) => Self::Io(io_err.to_string()),
            CoreError::Serialization(ser_err) => Self::MalformedPayload(ser_err.to_string()),
            CoreError::Network(msg) => Self::Network(msg),
            CoreError::FirewallBlocked(msg) => Self::FirewallBlocked(msg),
            CoreError::Storage(msg) => Self::Storage(msg),
            CoreError::RateLimited(msg) => Self::RateLimited(msg),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EngineStateDto {
    pub status: ProtectionStatus,
    pub kill_switch_armed: bool,
    pub screen_off_cutoff: bool,
    pub pause_remaining_secs: u64,
    pub active_peers_count: u32,
    pub download_mbps: f64,
    pub upload_mbps: f64,
    pub memory_mb: f64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QrPayloadDto {
    pub raw_json: String,
    pub dev_id: String,
    pub dev_name: String,
    pub ip: String,
    pub port: u16,
    pub pk_hex: String,
    pub expires_at_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingSessionDto {
    pub session_id: String,
    pub peer_dev_id: String,
    pub peer_dev_name: String,
    pub peer_ip: String,
    pub peer_port: u16,
    pub peer_pk_hex: String,
    pub sas_code: String,
    pub remaining_attempts: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerDto {
    pub dev_id: String,
    pub dev_name: String,
    pub ip: String,
    pub port: u16,
    pub pk_hex: String,
    pub paired_at_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferManifestDto {
    pub file_name: String,
    pub total_size: u64,
    pub chunk_size: u32,
    pub chunk_count: u32,
    pub root_hash_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferProgressDto {
    pub transfer_id: String,
    pub file_name: String,
    pub total_bytes: u64,
    pub transferred_bytes: u64,
    pub chunk_statuses: Vec<u8>,
    pub blake3_verified: bool,
    pub paused: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerMessageDto {
    pub message_id: String,
    pub sender_dev_id: String,
    pub body: String,
    pub created_at_unix: u64,
    pub ttl_secs: u64,
    pub expires_at_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkLogEventDto {
    pub timestamp_ms: u64,
    pub app_id: String,
    pub domain: String,
    pub dest_ip: String,
    pub action: String,
    pub reason: String,
    pub dropped_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticResultDto {
    pub dns_verdict: String,
    pub safesearch_ip: String,
    pub route_action: String,
    pub firewall_verdict: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppFirewallRuleDto {
    pub app_id: String,
    pub app_name: String,
    pub isolated: bool,
    pub wifi_only: bool,
    pub temp_allow_remaining_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterCatalogEntryDto {
    pub id: u16,
    pub name: String,
    pub url: String,
    pub rules_count: u64,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomFilterUrlDto {
    pub url: String,
    pub enabled: bool,
    pub rules_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomDomainRuleDto {
    pub domain: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecentDnsQueryDto {
    pub timestamp_ms: u64,
    pub timestamp_hms: String,
    pub qtype: String,
    pub domain: String,
    pub latency_ms: u64,
    pub blocked: bool,
    pub rule_tag: String,
    pub resolved_ip: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DashboardStateDto {
    pub app_version: String,
    pub device_name: String,
    pub shield_active: bool,
    pub status: ProtectionStatus,
    pub dns_listen_addr: String,
    pub total_queries: u64,
    pub blocked_queries: u64,
    pub block_rate_pct: f64,
    pub active_rules_count: u64,
    pub active_lists_count: u32,
    pub uptime_secs: u64,
    pub avg_latency_ms: f64,
    pub lan_sync_enabled: bool,
    pub auto_sync_enabled: bool,
    pub open_in_background: bool,
    pub launch_at_startup: bool,
    pub desired_shield_active: bool,
    pub android_notifications_enabled: bool,
    pub device_role: String,
    pub device_id: String,
    pub user_link_mode: String,
    pub is_admin_locked: bool,
    pub has_admin_vault: bool,
    pub onboarding_completed: bool,
    pub last_sync_at_unix: Option<u64>,
    pub last_sync_peer_id: Option<String>,
    pub last_sync_peer_name: Option<String>,
    pub config_hash: String,
    pub needs_sync: bool,
    pub safesearch_enabled: bool,
    pub extended_safesearch_enabled: bool,
    pub kill_switch_armed: bool,
    pub screen_off_cutoff: bool,
    pub theme: ThemeModePreference,
    pub filter_catalog: Vec<FilterCatalogEntryDto>,
    pub custom_filter_urls: Vec<CustomFilterUrlDto>,
    pub custom_domains: Vec<CustomDomainRuleDto>,
    #[serde(default)]
    pub allowlist: Vec<String>,
    pub recent_logs: Vec<RecentDnsQueryDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigSyncExportDto {
    pub qr_json: String,
    pub sync_code: String,
    pub dev_name: String,
    pub ts: u64,
    pub flags: u8,
    pub filter_ids: Vec<u16>,
    pub custom_filter_urls: Vec<String>,
    pub custom_domains: Vec<String>,
    pub lan_ip: Option<String>,
    pub lan_port: Option<u16>,
    pub qr_matrix_width: u32,
    pub qr_matrix_modules: Vec<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigSyncInspectDto {
    pub dev_name: String,
    pub ts: u64,
    pub dark_theme: bool,
    pub kill_switch: bool,
    pub screen_off_cutoff: bool,
    pub safe_search: bool,
    pub include_settings: bool,
    pub filter_ids: Vec<u16>,
    pub custom_filter_urls: Vec<String>,
    pub custom_domains: Vec<String>,
    pub lan_ip: Option<String>,
    pub lan_port: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsLookupResultDto {
    pub domain: String,
    pub qtype: String,
    pub blocked: bool,
    pub rule_tag: String,
    pub resolved_ip: String,
    pub latency_ms: u64,
    pub timestamp_hms: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanPeerDto {
    pub dev_id: String,
    pub dev_name: String,
    pub role: String,
    pub ip: String,
    pub port: u16,
    pub last_seen_secs_ago: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanSyncResultDto {
    pub success: bool,
    pub peer_name: String,
    pub peer_ip: String,
    pub synced_at_unix: u64,
    pub config_hash: String,
    pub message: String,
}
