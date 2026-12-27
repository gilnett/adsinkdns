use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tracing::debug;

use crate::crypto::admin_auth::{AdminSessionToken, EncryptedAdminVault};
use crate::crypto::{encode_hex, hash_blake3, IdentityKeyPair};
use crate::dns::DnsFilterEngine;
use crate::error::{Error, Result};
use crate::firewall::FirewallPolicyEngine;
use crate::transfer::ResumableTransferState;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

const IDENTITY_FILE: &str = "identity.key";
const TRUSTED_PEERS_FILE: &str = "trusted_peers.json";
const TRANSFERS_DIR: &str = "transfers";
const DNS_RULES_FILE: &str = "dns_rules.json";
const FIREWALL_RULES_FILE: &str = "firewall_rules.json";
const SETTINGS_FILE: &str = "settings.json";
const V02_CONFIG_FILE: &str = "v02_config.json";
const ADMIN_VAULT_FILE: &str = "admin_vault.enc";
const ADMIN_SESSION_FILE: &str = "admin_session.enc";
const FILTER_CACHE_DIR: &str = "filter_cache";
const FILTER_INDEX_FILE: &str = "filter_index.bin";

pub const CURRENT_CONFIG_SCHEMA_VERSION: u32 = 2;

fn default_legacy_schema_version() -> u32 {
    1
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedPeer {
    pub dev_id: String,
    pub dev_name: String,
    pub pk_hex: String,
    pub last_ip: String,
    pub last_port: u16,
    pub paired_at_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedTransferResume {
    pub transfer_id: String,
    pub file_name: String,
    pub total_size: u64,
    pub chunk_size: u32,
    pub total_chunks: u32,
    pub root_hash_hex: String,
    pub dest_path: String,
    pub received_mask: Vec<bool>,
    pub updated_at_unix: u64,
}

impl PersistedTransferResume {
    #[allow(clippy::too_many_arguments)]
    pub fn from_resumable_state(
        transfer_id: String,
        file_name: String,
        total_size: u64,
        chunk_size: u32,
        root_hash_hex: String,
        dest_path: String,
        updated_at_unix: u64,
        state: &ResumableTransferState,
    ) -> Self {
        let mut received_mask = Vec::with_capacity(state.total_chunks as usize);
        for idx in 0..state.total_chunks {
            received_mask.push(state.is_chunk_received(idx));
        }
        Self {
            transfer_id,
            file_name,
            total_size,
            chunk_size,
            total_chunks: state.total_chunks,
            root_hash_hex,
            dest_path,
            received_mask,
            updated_at_unix,
        }
    }

    pub fn to_resumable_state(&self) -> ResumableTransferState {
        let mut state = ResumableTransferState::new(self.total_chunks);
        for (idx, &received) in self
            .received_mask
            .iter()
            .take(self.total_chunks as usize)
            .enumerate()
        {
            if received {
                state.mark_received(idx as u32);
            }
        }
        state
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedDnsRules {
    pub blocklist: Vec<String>,
    pub allowlist: Vec<String>,
    pub custom_dns_port: Option<u16>,
    pub safesearch_enabled: bool,
}

impl PersistedDnsRules {
    pub fn from_engine(
        engine: &DnsFilterEngine,
        custom_dns_port: Option<u16>,
        safesearch_enabled: bool,
    ) -> Self {
        Self {
            blocklist: engine.blocklist_rules(),
            allowlist: engine.allowlist_rules(),
            custom_dns_port,
            safesearch_enabled,
        }
    }

    pub fn apply_to_engine(&self, engine: &mut DnsFilterEngine) {
        for domain in &self.blocklist {
            engine.add_block_rule(domain);
        }
        for domain in &self.allowlist {
            engine.add_allow_rule(domain);
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TempAllowEntry {
    pub package: String,
    pub expires_at_unix: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedFirewallRules {
    pub block_screen_off_enabled: bool,
    pub isolated_apps: Vec<String>,
    pub wifi_only_apps: Vec<String>,
    pub temp_allowed_apps: Vec<TempAllowEntry>,
}

impl PersistedFirewallRules {
    pub fn from_engine(
        engine: &FirewallPolicyEngine,
        block_screen_off_enabled: bool,
        now_unix: u64,
    ) -> Self {
        let snap = engine.snapshot(block_screen_off_enabled, now_unix);
        Self {
            block_screen_off_enabled: snap.block_screen_off_enabled,
            isolated_apps: snap.isolated_apps,
            wifi_only_apps: snap.wifi_only_apps,
            temp_allowed_apps: snap
                .temp_allowed_apps
                .into_iter()
                .map(|(package, expires_at_unix)| TempAllowEntry {
                    package,
                    expires_at_unix,
                })
                .collect(),
        }
    }

    pub fn apply_to_engine(&self, engine: &mut FirewallPolicyEngine, now_unix: u64) {
        for package in &self.isolated_apps {
            engine.isolate_app(package.clone());
        }
        for package in &self.wifi_only_apps {
            engine.set_wifi_only(package.clone());
        }
        for entry in &self.temp_allowed_apps {
            if entry.expires_at_unix >= now_unix {
                let remaining = entry.expires_at_unix - now_unix;
                engine.grant_temp_allow(entry.package.clone(), remaining, now_unix);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ThemePreference {
    #[default]
    Dark,
    Light,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSettings {
    pub device_name: String,
    pub theme: ThemePreference,
    pub protection_enabled: bool,
    pub kill_switch_enabled: bool,
    pub block_screen_off_enabled: bool,
    pub listen_port: u16,
    pub dns_port: u16,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            device_name: "AdSinkDNS".to_string(),
            theme: ThemePreference::Dark,
            protection_enabled: false,
            kill_switch_enabled: false,
            block_screen_off_enabled: true,
            listen_port: 42424,
            dns_port: 15353,
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_enabled_catalog_ids() -> Vec<u16> {
    vec![1, 2, 3, 4]
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedCustomFilterUrl {
    pub id: u16,
    pub name: String,
    pub url: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub rules_count: usize,
}

fn default_admin_role() -> String {
    "admin".to_string()
}

fn default_standalone_link_mode() -> String {
    "standalone".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedV02Config {
    #[serde(default = "default_legacy_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub lan_sync_enabled: bool,
    #[serde(default = "default_true")]
    pub safe_search_enabled: bool,
    #[serde(default)]
    pub extended_safesearch_enabled: bool,
    #[serde(default = "default_enabled_catalog_ids")]
    pub enabled_catalog_ids: Vec<u16>,
    #[serde(default)]
    pub custom_filter_urls: Vec<PersistedCustomFilterUrl>,
    #[serde(default)]
    pub custom_domains: Vec<String>,
    #[serde(default)]
    pub allowlist: Vec<String>,
    #[serde(default)]
    pub auto_sync_enabled: bool,
    #[serde(default)]
    pub open_in_background: bool,
    #[serde(default)]
    pub launch_at_startup: bool,
    #[serde(default)]
    pub desired_shield_active: Option<bool>,
    #[serde(default = "default_true")]
    pub android_notifications_enabled: bool,
    #[serde(default = "default_admin_role")]
    pub device_role: String,
    #[serde(default = "default_standalone_link_mode")]
    pub user_link_mode: String,
    #[serde(default)]
    pub admin_group_pubkeys: Vec<String>,
    #[serde(default)]
    pub onboarding_completed: bool,
    #[serde(default)]
    pub last_sync_at_unix: Option<u64>,
    #[serde(default)]
    pub last_sync_peer_id: Option<String>,
    #[serde(default)]
    pub last_sync_peer_name: Option<String>,
    #[serde(default)]
    pub last_synced_config_hash: Option<String>,
    #[serde(default)]
    pub revoked_lan_peer_ids: Vec<String>,
}

impl Default for PersistedV02Config {
    fn default() -> Self {
        Self {
            schema_version: CURRENT_CONFIG_SCHEMA_VERSION,
            lan_sync_enabled: false,
            safe_search_enabled: true,
            extended_safesearch_enabled: false,
            enabled_catalog_ids: default_enabled_catalog_ids(),
            custom_filter_urls: Vec::new(),
            custom_domains: Vec::new(),
            allowlist: Vec::new(),
            auto_sync_enabled: false,
            open_in_background: false,
            launch_at_startup: false,
            desired_shield_active: None,
            android_notifications_enabled: true,
            device_role: default_admin_role(),
            user_link_mode: default_standalone_link_mode(),
            admin_group_pubkeys: Vec::new(),
            onboarding_completed: false,
            last_sync_at_unix: None,
            last_sync_peer_id: None,
            last_sync_peer_name: None,
            last_synced_config_hash: None,
            revoked_lan_peer_ids: Vec::new(),
        }
    }
}

/// Computes a deterministic BLAKE3 hash of the syncable DNS/filter configuration.
/// Deterministically migrates a persisted config across schema versions (`v1 -> v2`).
/// Returns `true` when a migration occurred so callers can invalidate and rebuild
/// derived caches such as `filter_index.bin`.
pub fn migrate_v02_config(config: &mut PersistedV02Config) -> bool {
    if config.schema_version >= CURRENT_CONFIG_SCHEMA_VERSION {
        return false;
    }
    if config.schema_version < 2 {
        config.enabled_catalog_ids.sort_unstable();
        config.enabled_catalog_ids.dedup();
        config.schema_version = CURRENT_CONFIG_SCHEMA_VERSION;
    }
    true
}

pub fn compute_v02_config_hash(config: &PersistedV02Config) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"adsinkdns-v02-cfg-v1");
    hasher.update(&[u8::from(config.safe_search_enabled)]);
    hasher.update(&[u8::from(config.extended_safesearch_enabled)]);

    let mut ids = config.enabled_catalog_ids.clone();
    ids.sort_unstable();
    hasher.update(&(ids.len() as u32).to_le_bytes());
    for id in ids {
        hasher.update(&id.to_le_bytes());
    }

    let mut urls: Vec<_> = config
        .custom_filter_urls
        .iter()
        .map(|u| (u.url.as_str(), u.name.as_str(), u.enabled))
        .collect();
    urls.sort();
    hasher.update(&(urls.len() as u32).to_le_bytes());
    for (url, name, enabled) in urls {
        hasher.update(&(url.len() as u32).to_le_bytes());
        hasher.update(url.as_bytes());
        hasher.update(&(name.len() as u32).to_le_bytes());
        hasher.update(name.as_bytes());
        hasher.update(&[u8::from(enabled)]);
    }

    let mut domains = config.custom_domains.clone();
    domains.sort();
    hasher.update(&(domains.len() as u32).to_le_bytes());
    for d in domains {
        hasher.update(&(d.len() as u32).to_le_bytes());
        hasher.update(d.as_bytes());
    }

    let mut allow = config.allowlist.clone();
    allow.sort();
    hasher.update(&(allow.len() as u32).to_le_bytes());
    for a in allow {
        hasher.update(&(a.len() as u32).to_le_bytes());
        hasher.update(a.as_bytes());
    }

    hasher.finalize().to_hex().to_string()
}

#[derive(Debug, Clone)]
pub struct LocalStore {
    data_dir: PathBuf,
}

impl LocalStore {
    pub fn open(data_dir: impl Into<PathBuf>) -> Result<Self> {
        let data_dir = data_dir.into();
        fs::create_dir_all(&data_dir)?;
        fs::create_dir_all(data_dir.join(TRANSFERS_DIR))?;
        fs::create_dir_all(data_dir.join(FILTER_CACHE_DIR))?;
        debug!(path = %data_dir.display(), "Opened AdSinkDNS local store");
        Ok(Self { data_dir })
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    // --- 1. Device Ed25519 Identity ---

    pub fn load_or_create_identity(&self) -> Result<IdentityKeyPair> {
        let path = self.data_dir.join(IDENTITY_FILE);
        match fs::read(&path) {
            Ok(bytes) => {
                let seed: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
                    Error::Storage(format!(
                        "Corrupt identity key file {}: expected 32 bytes, found {}",
                        path.display(),
                        bytes.len()
                    ))
                })?;
                Ok(IdentityKeyPair::from_bytes(&seed))
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                let identity = IdentityKeyPair::generate();
                atomic_write_bytes(&path, &identity.to_bytes(), true)?;
                Ok(identity)
            }
            Err(err) => Err(Error::Io(err)),
        }
    }

    pub fn rotate_identity(&self) -> Result<IdentityKeyPair> {
        let path = self.data_dir.join(IDENTITY_FILE);
        let identity = IdentityKeyPair::generate();
        atomic_write_bytes(&path, &identity.to_bytes(), true)?;
        Ok(identity)
    }

    // --- 2. Trusted Peers ---

    pub fn load_trusted_peers(&self) -> Result<Vec<TrustedPeer>> {
        read_json_or_default(&self.data_dir.join(TRUSTED_PEERS_FILE))
    }

    pub fn save_trusted_peers(&self, peers: &[TrustedPeer]) -> Result<()> {
        write_json_atomic(&self.data_dir.join(TRUSTED_PEERS_FILE), peers, false)
    }

    pub fn upsert_trusted_peer(&self, peer: TrustedPeer) -> Result<Vec<TrustedPeer>> {
        let mut peers = self.load_trusted_peers()?;
        peers.retain(|p| p.dev_id != peer.dev_id && p.pk_hex != peer.pk_hex);
        peers.push(peer);
        self.save_trusted_peers(&peers)?;
        Ok(peers)
    }

    pub fn remove_trusted_peer(&self, dev_id: &str) -> Result<bool> {
        let mut peers = self.load_trusted_peers()?;
        let original_len = peers.len();
        peers.retain(|p| p.dev_id != dev_id);
        let removed = peers.len() != original_len;
        if removed {
            self.save_trusted_peers(&peers)?;
        }
        Ok(removed)
    }

    pub fn find_trusted_peer_by_id(&self, dev_id: &str) -> Result<Option<TrustedPeer>> {
        let peers = self.load_trusted_peers()?;
        Ok(peers.into_iter().find(|p| p.dev_id == dev_id))
    }

    pub fn find_trusted_peer_by_pk(&self, pk_hex: &str) -> Result<Option<TrustedPeer>> {
        let peers = self.load_trusted_peers()?;
        Ok(peers.into_iter().find(|p| p.pk_hex == pk_hex))
    }

    // --- 3. Transfer Resume State ---

    fn transfer_state_path(&self, transfer_id: &str) -> PathBuf {
        let digest = hash_blake3(transfer_id.as_bytes());
        let file_name = format!("{}.json", encode_hex(&digest));
        self.data_dir.join(TRANSFERS_DIR).join(file_name)
    }

    pub fn save_transfer_state(&self, state: &PersistedTransferResume) -> Result<()> {
        if state.transfer_id.is_empty() {
            return Err(Error::Storage(
                "Cannot save transfer state with empty transfer_id".into(),
            ));
        }
        let path = self.transfer_state_path(&state.transfer_id);
        write_json_atomic(&path, state, false)
    }

    pub fn load_transfer_state(
        &self,
        transfer_id: &str,
    ) -> Result<Option<PersistedTransferResume>> {
        if transfer_id.is_empty() {
            return Ok(None);
        }
        let path = self.transfer_state_path(transfer_id);
        match fs::read(&path) {
            Ok(bytes) => {
                let state = serde_json::from_slice(&bytes).map_err(|e| {
                    Error::Storage(format!(
                        "Corrupt transfer state JSON in {}: {e}",
                        path.display()
                    ))
                })?;
                Ok(Some(state))
            }
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
            Err(err) => Err(Error::Io(err)),
        }
    }

    pub fn list_transfer_states(&self) -> Result<Vec<PersistedTransferResume>> {
        let dir = self.data_dir.join(TRANSFERS_DIR);
        let mut results = Vec::new();
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let bytes = fs::read(&path)?;
            let state: PersistedTransferResume = serde_json::from_slice(&bytes).map_err(|e| {
                Error::Storage(format!(
                    "Corrupt transfer state JSON in {}: {e}",
                    path.display()
                ))
            })?;
            results.push(state);
        }
        Ok(results)
    }

    pub fn delete_transfer_state(&self, transfer_id: &str) -> Result<bool> {
        if transfer_id.is_empty() {
            return Ok(false);
        }
        let path = self.transfer_state_path(transfer_id);
        match fs::remove_file(&path) {
            Ok(()) => Ok(true),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
            Err(err) => Err(Error::Io(err)),
        }
    }

    // --- 4. DNS Rules ---

    pub fn load_dns_rules(&self) -> Result<PersistedDnsRules> {
        read_json_or_default(&self.data_dir.join(DNS_RULES_FILE))
    }

    pub fn save_dns_rules(&self, rules: &PersistedDnsRules) -> Result<()> {
        write_json_atomic(&self.data_dir.join(DNS_RULES_FILE), rules, false)
    }

    // --- 5. Firewall Rules ---

    pub fn load_firewall_rules(&self) -> Result<PersistedFirewallRules> {
        read_json_or_default(&self.data_dir.join(FIREWALL_RULES_FILE))
    }

    pub fn save_firewall_rules(&self, rules: &PersistedFirewallRules) -> Result<()> {
        write_json_atomic(&self.data_dir.join(FIREWALL_RULES_FILE), rules, false)
    }

    // --- 6. App Settings & Theme ---

    pub fn load_settings(&self) -> Result<AppSettings> {
        read_json_or_default(&self.data_dir.join(SETTINGS_FILE))
    }

    pub fn save_settings(&self, settings: &AppSettings) -> Result<()> {
        write_json_atomic(&self.data_dir.join(SETTINGS_FILE), settings, false)
    }

    // --- 7. v0.2 Config & Remote Filter List Cache ---

    pub fn filter_index_path(&self) -> PathBuf {
        self.data_dir.join(FILTER_INDEX_FILE)
    }

    pub fn load_v02_config(&self) -> Result<PersistedV02Config> {
        let path = self.data_dir.join(V02_CONFIG_FILE);
        let existed = path.exists();
        let mut config: PersistedV02Config = read_json_or_default(&path)?;
        if migrate_v02_config(&mut config) {
            let _ = fs::remove_file(self.filter_index_path());
            if existed {
                let _ = self.save_v02_config(&config);
            }
        }
        Ok(config)
    }

    pub fn save_v02_config(&self, config: &PersistedV02Config) -> Result<()> {
        write_json_atomic(&self.data_dir.join(V02_CONFIG_FILE), config, false)
    }

    pub fn save_admin_vault(&self, vault: &EncryptedAdminVault) -> Result<()> {
        write_json_atomic(&self.data_dir.join(ADMIN_VAULT_FILE), vault, true)
    }

    pub fn load_admin_vault(&self) -> Result<Option<EncryptedAdminVault>> {
        let path = self.data_dir.join(ADMIN_VAULT_FILE);
        match fs::read(&path) {
            Ok(bytes) => {
                let vault = serde_json::from_slice(&bytes)
                    .map_err(|e| Error::Storage(format!("Corrupt admin vault: {e}")))?;
                Ok(Some(vault))
            }
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
            Err(err) => Err(Error::Io(err)),
        }
    }

    pub fn save_admin_session(&self, token: &AdminSessionToken) -> Result<()> {
        write_json_atomic(&self.data_dir.join(ADMIN_SESSION_FILE), token, true)
    }

    pub fn load_admin_session(&self) -> Result<Option<AdminSessionToken>> {
        let path = self.data_dir.join(ADMIN_SESSION_FILE);
        match fs::read(&path) {
            Ok(bytes) => {
                let token = serde_json::from_slice(&bytes)
                    .map_err(|e| Error::Storage(format!("Corrupt admin session: {e}")))?;
                Ok(Some(token))
            }
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
            Err(err) => Err(Error::Io(err)),
        }
    }

    pub fn delete_admin_session(&self) -> Result<()> {
        let path = self.data_dir.join(ADMIN_SESSION_FILE);
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
            Err(err) => Err(Error::Io(err)),
        }
    }

    pub fn delete_admin_vault(&self) -> Result<()> {
        let path = self.data_dir.join(ADMIN_VAULT_FILE);
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
            Err(err) => Err(Error::Io(err)),
        }
    }

    fn filter_cache_path(&self, cache_key: &str) -> PathBuf {
        let digest = hash_blake3(cache_key.as_bytes());
        let file_name = format!("{}.txt", encode_hex(&digest));
        self.data_dir.join(FILTER_CACHE_DIR).join(file_name)
    }

    pub fn save_cached_filter_domains(
        &self,
        cache_key: &str,
        domains: &HashSet<String>,
    ) -> Result<()> {
        if cache_key.is_empty() {
            return Err(Error::Storage(
                "Cannot save cached filter domains with empty cache_key".into(),
            ));
        }
        let mut sorted: Vec<&str> = domains.iter().map(String::as_str).collect();
        sorted.sort_unstable();
        let content = sorted.join("\n");
        let path = self.filter_cache_path(cache_key);
        atomic_write_bytes(&path, content.as_bytes(), false)
    }

    pub fn load_cached_filter_domains(&self, cache_key: &str) -> Result<Option<HashSet<String>>> {
        if cache_key.is_empty() {
            return Ok(None);
        }
        let path = self.filter_cache_path(cache_key);
        match fs::read_to_string(&path) {
            Ok(content) => {
                let domains = content
                    .lines()
                    .map(str::trim)
                    .filter(|line| !line.is_empty())
                    .map(str::to_string)
                    .collect();
                Ok(Some(domains))
            }
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
            Err(err) => Err(Error::Io(err)),
        }
    }

    pub fn delete_cached_filter_domains(&self, cache_key: &str) -> Result<bool> {
        if cache_key.is_empty() {
            return Ok(false);
        }
        let path = self.filter_cache_path(cache_key);
        match fs::remove_file(&path) {
            Ok(()) => Ok(true),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
            Err(err) => Err(Error::Io(err)),
        }
    }
}

fn read_json_or_default<T: DeserializeOwned + Default>(path: &Path) -> Result<T> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|e| Error::Storage(format!("Corrupt JSON in {}: {e}", path.display()))),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(T::default()),
        Err(err) => Err(Error::Io(err)),
    }
}

fn write_json_atomic<T: Serialize + ?Sized>(path: &Path, value: &T, sensitive: bool) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(value)?;
    atomic_write_bytes(path, &bytes, sensitive)
}

fn atomic_write_bytes(path: &Path, data: &[u8], sensitive: bool) -> Result<()> {
    let parent = path.parent().ok_or_else(|| {
        Error::Storage(format!(
            "Target path has no parent directory: {}",
            path.display()
        ))
    })?;
    let stem = path.file_name().and_then(|s| s.to_str()).unwrap_or("state");
    let pid = std::process::id();
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".tmp.{stem}.{pid}.{seq}"));

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if sensitive {
            options.mode(0o600);
        }
    }
    #[cfg(not(unix))]
    let _ = sensitive;

    let mut file = options.open(&tmp_path)?;
    if let Err(err) = write_sync_and_drop(&mut file, data) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    drop(file);

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(Error::Io(err));
    }

    Ok(())
}

fn write_sync_and_drop(file: &mut fs::File, data: &[u8]) -> Result<()> {
    file.write_all(data)?;
    file.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::DnsVerdict;
    use crate::firewall::{AppState, BlockReason, NetworkInterfaceType, PolicyVerdict};
    use tempfile::tempdir;

    #[test]
    fn test_identity_persistence_and_corrupt_rejection() {
        let dir = tempdir().expect("tempdir");
        let store = LocalStore::open(dir.path()).expect("open store");

        let id1 = store.load_or_create_identity().expect("create identity");
        let id2 = store.load_or_create_identity().expect("reload identity");
        assert_eq!(id1.public_key_bytes(), id2.public_key_bytes());
        assert_eq!(id1.to_bytes(), id2.to_bytes());

        // Corrupt identity file must return Storage error and NOT silently overwrite
        let corrupt_bytes = [0xAAu8; 17];
        fs::write(dir.path().join(IDENTITY_FILE), corrupt_bytes).expect("write corrupt key");
        let err = store
            .load_or_create_identity()
            .expect_err("corrupt key must fail");
        assert!(matches!(err, Error::Storage(_)));
        assert_eq!(
            fs::read(dir.path().join(IDENTITY_FILE)).expect("read back"),
            corrupt_bytes
        );
    }

    #[test]
    fn test_trusted_peers_crud_roundtrip() {
        let dir = tempdir().expect("tempdir");
        let store = LocalStore::open(dir.path()).expect("open store");
        assert!(store.load_trusted_peers().expect("empty").is_empty());

        let peer_a = TrustedPeer {
            dev_id: "dev_a".into(),
            dev_name: "Pixel 8".into(),
            pk_hex: "aa".repeat(32),
            last_ip: "192.168.1.25".into(),
            last_port: 42424,
            paired_at_unix: 1_700_000_000,
        };
        store.upsert_trusted_peer(peer_a.clone()).expect("upsert");

        assert_eq!(
            store.find_trusted_peer_by_id("dev_a").expect("find by id"),
            Some(peer_a.clone())
        );
        assert_eq!(
            store
                .find_trusted_peer_by_pk(&peer_a.pk_hex)
                .expect("find by pk"),
            Some(peer_a)
        );

        // Update existing peer IP
        let updated = TrustedPeer {
            dev_id: "dev_a".into(),
            dev_name: "Pixel 8 Pro".into(),
            pk_hex: "aa".repeat(32),
            last_ip: "192.168.1.30".into(),
            last_port: 42425,
            paired_at_unix: 1_700_000_100,
        };
        let list = store.upsert_trusted_peer(updated.clone()).expect("update");
        assert_eq!(list.len(), 1);
        assert_eq!(list[0], updated);

        assert!(store.remove_trusted_peer("dev_a").expect("remove"));
        assert!(!store.remove_trusted_peer("dev_a").expect("remove missing"));
        assert!(store.load_trusted_peers().expect("empty").is_empty());
    }

    #[test]
    fn test_upsert_trusted_peer_enforces_dev_id_and_pk_hex_uniqueness() {
        let dir = tempdir().expect("tempdir");
        let store = LocalStore::open(dir.path()).expect("open store");

        let peer_1 = TrustedPeer {
            dev_id: "dev_1".into(),
            dev_name: "Device 1".into(),
            pk_hex: "aa".repeat(32),
            last_ip: "192.168.1.10".into(),
            last_port: 42424,
            paired_at_unix: 1_700_000_001,
        };
        let peer_2 = TrustedPeer {
            dev_id: "dev_2".into(),
            dev_name: "Device 2".into(),
            pk_hex: "bb".repeat(32),
            last_ip: "192.168.1.20".into(),
            last_port: 42424,
            paired_at_unix: 1_700_000_002,
        };
        store.upsert_trusted_peer(peer_1).expect("upsert peer_1");
        store.upsert_trusted_peer(peer_2).expect("upsert peer_2");

        // Cross-colliding dev_id (peer_1) + pk_hex (peer_2) must replace both
        let colliding = TrustedPeer {
            dev_id: "dev_1".into(),
            dev_name: "Rotated Peer".into(),
            pk_hex: "bb".repeat(32),
            last_ip: "192.168.1.30".into(),
            last_port: 42425,
            paired_at_unix: 1_700_000_003,
        };
        let peers_after_collision = store
            .upsert_trusted_peer(colliding.clone())
            .expect("upsert colliding");
        assert_eq!(peers_after_collision, vec![colliding]);
        assert_eq!(
            store.load_trusted_peers().expect("reload").len(),
            1,
            "duplicate pk_hex entry must not remain"
        );

        // Same pk_hex with renamed dev_id must replace the prior record
        let peer_3 = TrustedPeer {
            dev_id: "dev_3".into(),
            dev_name: "Device 3".into(),
            pk_hex: "cc".repeat(32),
            last_ip: "192.168.1.40".into(),
            last_port: 42424,
            paired_at_unix: 1_700_000_004,
        };
        store.upsert_trusted_peer(peer_3).expect("upsert peer_3");
        let renamed = TrustedPeer {
            dev_id: "dev_3_renamed".into(),
            dev_name: "Device 3 Renamed".into(),
            pk_hex: "cc".repeat(32),
            last_ip: "192.168.1.41".into(),
            last_port: 42424,
            paired_at_unix: 1_700_000_005,
        };
        let peers_final = store
            .upsert_trusted_peer(renamed.clone())
            .expect("upsert renamed");
        assert_eq!(peers_final.len(), 2);
        assert!(store
            .find_trusted_peer_by_id("dev_3")
            .expect("find old id")
            .is_none());
        assert_eq!(
            store
                .find_trusted_peer_by_pk(&"cc".repeat(32))
                .expect("find by pk"),
            Some(renamed)
        );
    }

    #[test]
    fn test_transfer_resume_roundtrip_and_path_traversal_safety() {
        let dir = tempdir().expect("tempdir");
        let store = LocalStore::open(dir.path()).expect("open store");

        let mut state = ResumableTransferState::new(4);
        state.mark_received(0);
        state.mark_received(2);

        let evil_transfer_id = "../../../../etc/passwd_escape";
        let persisted = PersistedTransferResume::from_resumable_state(
            evil_transfer_id.into(),
            "backup.tar".into(),
            3_500_000,
            1_048_576,
            "bb".repeat(32),
            "/tmp/backup.tar".into(),
            1_700_000_200,
            &state,
        );

        store
            .save_transfer_state(&persisted)
            .expect("save transfer state");

        // Verify file lives strictly inside data_dir/transfers/
        let transfer_files: Vec<_> = fs::read_dir(dir.path().join(TRANSFERS_DIR))
            .expect("read transfers dir")
            .collect();
        assert_eq!(transfer_files.len(), 1);

        let loaded = store
            .load_transfer_state(evil_transfer_id)
            .expect("load transfer")
            .expect("present");
        assert_eq!(loaded, persisted);

        let restored_state = loaded.to_resumable_state();
        assert_eq!(restored_state.missing_chunks(), vec![1, 3]);
        assert!(!restored_state.is_complete());

        assert_eq!(store.list_transfer_states().expect("list").len(), 1);
        assert!(store
            .delete_transfer_state(evil_transfer_id)
            .expect("delete"));
        assert!(store
            .load_transfer_state(evil_transfer_id)
            .expect("load deleted")
            .is_none());
    }

    #[test]
    fn test_dns_rules_persistence_and_apply() {
        let dir = tempdir().expect("tempdir");
        let store = LocalStore::open(dir.path()).expect("open store");

        let rules = PersistedDnsRules {
            blocklist: vec!["ads.tracker.example".into()],
            allowlist: vec!["safe.ads.tracker.example".into()],
            custom_dns_port: Some(15353),
            safesearch_enabled: true,
        };
        store.save_dns_rules(&rules).expect("save dns rules");

        let loaded = store.load_dns_rules().expect("load dns rules");
        assert_eq!(loaded, rules);

        let mut engine = DnsFilterEngine::new();
        loaded.apply_to_engine(&mut engine);
        assert!(matches!(
            engine.evaluate("ads.tracker.example"),
            DnsVerdict::Block(_)
        ));
        assert_eq!(
            engine.evaluate("safe.ads.tracker.example"),
            DnsVerdict::Allow
        );
    }

    #[test]
    fn test_firewall_rules_persistence_and_expiry_apply() {
        let dir = tempdir().expect("tempdir");
        let store = LocalStore::open(dir.path()).expect("open store");
        let now = 10_000u64;

        let rules = PersistedFirewallRules {
            block_screen_off_enabled: true,
            isolated_apps: vec!["com.evil.spyware".into()],
            wifi_only_apps: vec!["com.large.updater".into()],
            temp_allowed_apps: vec![
                TempAllowEntry {
                    package: "com.active.temp".into(),
                    expires_at_unix: now + 300,
                },
                TempAllowEntry {
                    package: "com.expired.temp".into(),
                    expires_at_unix: now - 10,
                },
            ],
        };
        store.save_firewall_rules(&rules).expect("save fw rules");

        let loaded = store.load_firewall_rules().expect("load fw rules");
        assert_eq!(loaded, rules);

        let mut engine = FirewallPolicyEngine::new();
        engine.set_screen_state(false);
        engine.set_network_type(NetworkInterfaceType::MeteredCellular);
        loaded.apply_to_engine(&mut engine, now);

        assert_eq!(
            engine.evaluate("com.evil.spyware", AppState::Foreground, now, true),
            PolicyVerdict::Block(BlockReason::IsolatedQuarantine)
        );
        assert_eq!(
            engine.evaluate("com.large.updater", AppState::Foreground, now, true),
            PolicyVerdict::Block(BlockReason::MeteredCellularRestricted)
        );
        assert_eq!(
            engine.evaluate("com.active.temp", AppState::Background, now + 100, true),
            PolicyVerdict::Allow
        );
        assert_eq!(
            engine.evaluate("com.expired.temp", AppState::Background, now, true),
            PolicyVerdict::Block(BlockReason::ScreenOffCutoff)
        );
    }

    #[test]
    fn test_settings_and_theme_preference_roundtrip() {
        let dir = tempdir().expect("tempdir");
        let store = LocalStore::open(dir.path()).expect("open store");

        let defaults = store.load_settings().expect("default settings");
        assert_eq!(defaults.theme, ThemePreference::Dark);

        let custom = AppSettings {
            device_name: "Studio Desktop".into(),
            theme: ThemePreference::Light,
            protection_enabled: true,
            kill_switch_enabled: false,
            block_screen_off_enabled: true,
            listen_port: 42424,
            dns_port: 15353,
        };
        store.save_settings(&custom).expect("save settings");

        let reloaded = LocalStore::open(dir.path())
            .expect("reopen")
            .load_settings()
            .expect("load settings");
        assert_eq!(reloaded, custom);
        assert_eq!(reloaded.theme, ThemePreference::Light);
    }

    #[test]
    fn test_persisted_rules_from_engine_roundtrip() {
        let mut dns = DnsFilterEngine::new();
        dns.add_block_rule("ads.example.com");
        dns.add_allow_rule("safe.ads.example.com");
        let dns_persisted = PersistedDnsRules::from_engine(&dns, Some(15353), true);
        assert_eq!(dns_persisted.blocklist, vec!["ads.example.com".to_string()]);
        assert_eq!(
            dns_persisted.allowlist,
            vec!["safe.ads.example.com".to_string()]
        );

        let now = 2_000u64;
        let mut fw = FirewallPolicyEngine::new();
        fw.isolate_app("com.bad.app".into());
        fw.set_wifi_only("com.hd.app".into());
        fw.grant_temp_allow("com.tmp.app".into(), 120, now);
        fw.grant_temp_allow("com.old.app".into(), 5, now - 10);

        let fw_persisted = PersistedFirewallRules::from_engine(&fw, true, now);
        assert_eq!(fw_persisted.isolated_apps, vec!["com.bad.app".to_string()]);
        assert_eq!(fw_persisted.wifi_only_apps, vec!["com.hd.app".to_string()]);
        assert_eq!(
            fw_persisted.temp_allowed_apps,
            vec![TempAllowEntry {
                package: "com.tmp.app".into(),
                expires_at_unix: now + 120,
            }]
        );
    }

    #[test]
    fn test_v02_config_defaults_and_roundtrip() {
        let dir = tempdir().expect("tempdir");
        let store = LocalStore::open(dir.path()).expect("open store");
        assert!(dir.path().join(FILTER_CACHE_DIR).is_dir());

        let defaults = store.load_v02_config().expect("load defaults");
        assert!(!defaults.lan_sync_enabled);
        assert!(defaults.safe_search_enabled);
        assert_eq!(defaults.enabled_catalog_ids, vec![1, 2, 3, 4]);
        assert!(defaults.custom_filter_urls.is_empty());
        assert!(defaults.custom_domains.is_empty());
        assert!(defaults.allowlist.is_empty());

        // Partial JSON from older schema must fill defaults via #[serde(default)]
        fs::write(dir.path().join(V02_CONFIG_FILE), "{}").expect("write minimal json");
        let migrated = store.load_v02_config().expect("load minimal json");
        assert_eq!(migrated, defaults);

        let custom = PersistedV02Config {
            schema_version: CURRENT_CONFIG_SCHEMA_VERSION,
            lan_sync_enabled: true,
            safe_search_enabled: false,
            extended_safesearch_enabled: true,
            enabled_catalog_ids: vec![1, 3, 5],
            custom_filter_urls: vec![PersistedCustomFilterUrl {
                id: 101,
                name: "AdAway".into(),
                url: "https://adaway.org/hosts.txt".into(),
                enabled: true,
                rules_count: 42,
            }],
            custom_domains: vec!["tracker.example.com".into()],
            allowlist: vec!["safe.example.com".into()],
            auto_sync_enabled: true,
            open_in_background: true,
            launch_at_startup: true,
            desired_shield_active: Some(true),
            android_notifications_enabled: false,
            device_role: "user".into(),
            user_link_mode: "managed".into(),
            admin_group_pubkeys: vec!["ab".repeat(32)],
            onboarding_completed: true,
            last_sync_at_unix: Some(1_765_000_000),
            last_sync_peer_id: Some("peer-123".into()),
            last_sync_peer_name: Some("Pixel-8".into()),
            last_synced_config_hash: Some("abc123".into()),
            revoked_lan_peer_ids: vec!["revoked-peer-1".into()],
        };
        store.save_v02_config(&custom).expect("save v02 config");
        let reloaded = store.load_v02_config().expect("reload v02 config");
        assert_eq!(reloaded, custom);
        assert_eq!(
            compute_v02_config_hash(&custom),
            compute_v02_config_hash(&reloaded)
        );
        assert_ne!(
            compute_v02_config_hash(&custom),
            compute_v02_config_hash(&defaults)
        );
    }

    #[test]
    fn test_filter_cache_roundtrip_and_path_traversal_safety() {
        let dir = tempdir().expect("tempdir");
        let store = LocalStore::open(dir.path()).expect("open store");

        let evil_key = "../../../../etc/shadow";
        let mut domains = HashSet::new();
        domains.insert("ads.example.com".to_string());
        domains.insert("metrics.example.net".to_string());

        assert!(store
            .load_cached_filter_domains(evil_key)
            .expect("missing")
            .is_none());

        store
            .save_cached_filter_domains(evil_key, &domains)
            .expect("save cached domains");

        let cache_files: Vec<_> = fs::read_dir(dir.path().join(FILTER_CACHE_DIR))
            .expect("read filter_cache")
            .collect();
        assert_eq!(cache_files.len(), 1);

        let loaded = store
            .load_cached_filter_domains(evil_key)
            .expect("load cached")
            .expect("present");
        assert_eq!(loaded, domains);

        assert!(store
            .delete_cached_filter_domains(evil_key)
            .expect("delete"));
        assert!(!store
            .delete_cached_filter_domains(evil_key)
            .expect("delete missing"));
        assert!(store
            .load_cached_filter_domains(evil_key)
            .expect("after delete")
            .is_none());

        assert!(matches!(
            store.save_cached_filter_domains("", &domains),
            Err(Error::Storage(_))
        ));
    }

    #[test]
    fn test_rotate_identity_generates_distinct_key_and_persists_atomically() {
        let dir = tempdir().expect("tempdir");
        let store = LocalStore::open(dir.path()).expect("open store");

        let id1 = store.load_or_create_identity().expect("initial identity");
        let id2 = store.rotate_identity().expect("first rotation");
        assert_ne!(id1.public_key_bytes(), id2.public_key_bytes());
        assert_ne!(id1.to_bytes(), id2.to_bytes());

        // Re-opening LocalStore must load the rotated identity from disk
        let reopened = LocalStore::open(dir.path()).expect("reopen store");
        let reloaded = reopened
            .load_or_create_identity()
            .expect("reload rotated identity");
        assert_eq!(reloaded.public_key_bytes(), id2.public_key_bytes());
        assert_eq!(reloaded.to_bytes(), id2.to_bytes());

        // Consecutive rotation must produce another distinct key with no leftover .tmp file
        let id3 = reopened.rotate_identity().expect("second rotation");
        assert_ne!(id3.public_key_bytes(), id2.public_key_bytes());
        assert_ne!(id3.public_key_bytes(), id1.public_key_bytes());
        let has_tmp = fs::read_dir(dir.path())
            .expect("read store dir")
            .filter_map(|e| e.ok())
            .any(|e| e.file_name().to_string_lossy().ends_with(".tmp"));
        assert!(!has_tmp, "atomic write must not leave leftover .tmp files");
    }
}
