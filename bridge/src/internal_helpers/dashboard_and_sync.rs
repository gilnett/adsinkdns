use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use adsinkdns_core::crypto::admin_auth::AdminRoleLinkMode;
use adsinkdns_core::dns::{format_hms_from_unix_ms, DnsQueryLog, DnsVerdict, SafeSearchEngine};
use adsinkdns_core::net::{DiscoveryConfig, LanDiscoveryService};
use adsinkdns_core::pairing::{qr_matrix_from_text, QrConfigSyncPayload};
use adsinkdns_core::storage::compute_v02_config_hash;

use crate::api::dto::{
    BridgeError, ConfigSyncExportDto, ConfigSyncInspectDto, CustomDomainRuleDto,
    CustomFilterUrlDto, DashboardStateDto, DnsLookupResultDto, FilterCatalogEntryDto, LanPeerDto,
    LanSyncResultDto, NetworkLogEventDto, ProtectionStatus, RecentDnsQueryDto, ThemeModePreference,
};

use super::dns_and_firewall::{qtype_label_to_num, qtype_num_to_label};
use super::settings_and_admin::filter_lan_peers;
use super::{
    global_runtime, now_unix_ms, now_unix_secs, spawn_background_filter_hydration, EngineInner,
};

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

    let (
        filter_catalog,
        custom_filter_urls,
        custom_domains,
        active_rules_count,
        active_lists_count,
    ) = {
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
    let bound_port = inner.bound_dns_port.load(Ordering::Relaxed);
    let effective_port = if bound_port > 0 {
        bound_port
    } else {
        inner.dns_port
    };
    let dns_listen_addr = if effective_port == 0 {
        "unbound".to_string()
    } else if inner.dns53_active.load(Ordering::Relaxed) {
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
    let has_admin_vault = inner.store.load_admin_vault().ok().flatten().is_some();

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
        allowlist: v02_snapshot.allowlist,
        recent_logs,
    })
}

pub fn toggle_filter_list_inner(
    inner: &Arc<EngineInner>,
    id: u16,
    enabled: bool,
) -> Result<DashboardStateDto, BridgeError> {
    inner.ensure_not_shutdown()?;
    inner.ensure_policy_writable()?;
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
    inner.ensure_policy_writable()?;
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
    inner.ensure_policy_writable()?;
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
    inner.ensure_policy_writable()?;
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

pub(super) fn is_user_paired_to_admin(inner: &Arc<EngineInner>) -> bool {
    let role = inner.device_role.read().unwrap_or_else(|p| p.into_inner());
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
    inner.ensure_policy_writable()?;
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
    let extended_safesearch_on = inner.extended_safesearch_enabled.load(Ordering::Relaxed);
    let (blocked, safesearch_rewritten, resolved_ip, reason, rule_tag) = match verdict {
        DnsVerdict::Block(msg) => {
            let sinkhole = if qtype_num == 28 { "::" } else { "0.0.0.0" };
            (
                true,
                false,
                sinkhole.to_string(),
                msg.to_string(),
                matched_tag,
            )
        }
        DnsVerdict::Allow => {
            if safesearch_on {
                if let Some((canonical, vip)) =
                    SafeSearchEngine::rewrite_domain_with_extended(&cleaned, extended_safesearch_on)
                {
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

    let (filter_ids, custom_filter_urls, custom_domains, allowlist_domains) = {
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
        let allow = guard.allowlist_rules();
        (ids, urls, doms, allow)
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
    )?
    .with_allowlist_domains(&id_snap, allowlist_domains)?;

    let qr_json = payload.to_json()?;
    let sync_code = payload.to_ad2_sync_code()?;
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
    let allow_legacy = !is_user_paired_to_admin(inner);
    let (payload, _is_legacy) =
        QrConfigSyncPayload::from_raw_and_verify_with_legacy_ad2(&raw_payload, now, allow_legacy)?;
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
    let already_paired = is_user_paired_to_admin(inner);
    let (payload, is_legacy_unsigned) = QrConfigSyncPayload::from_raw_and_verify_with_legacy_ad2(
        &raw_payload,
        now,
        !already_paired,
    )?;
    if already_paired {
        ensure_paired_admin_matches(inner, &payload.dev_name)?;
        let sender_pk_hex: String = payload
            .ed25519_pub
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let pinned_pk = inner
            .last_sync_peer_id
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let group_pks = inner
            .admin_auth
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .admin_group_pubkeys
            .clone();
        let matches_pinned = pinned_pk
            .as_deref()
            .map(|p| p.eq_ignore_ascii_case(&sender_pk_hex))
            .unwrap_or(false);
        let matches_group = group_pks
            .iter()
            .any(|p| p.eq_ignore_ascii_case(&sender_pk_hex));
        if !matches_pinned && !matches_group {
            return Err(BridgeError::Crypto(
                "Unauthorized Admin key — signed sync code does not match paired Admin Ed25519 key"
                    .to_string(),
            ));
        }
    }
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
        guard.apply_allowlist_sync(&payload.allowlist_domains, replace)?;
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

    // Option C hybrid transition: legacy unsigned AD2 codes on unpaired devices
    // apply one-shot filter rules WITHOUT pinning an Admin identity or enabling LAN auto-sync.
    if !is_legacy_unsigned {
        *inner
            .last_sync_at_unix
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(now);
        *inner
            .last_sync_peer_name
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(payload.dev_name.clone());
        let pk_hex: String = payload
            .ed25519_pub
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        *inner
            .last_sync_peer_id
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(pk_hex);

        if is_user_paired_to_admin(inner) {
            inner.lan_sync_enabled.store(true, Ordering::Relaxed);
            let _ = start_lan_sync_services(inner, 15354);
        }
    }

    inner.persist_dns_rules()?;
    inner.persist_firewall_rules()?;
    inner.persist_settings()?;
    inner.broadcast_state();

    get_dashboard_state_inner(inner)
}

pub fn start_lan_sync_services(
    inner: &Arc<EngineInner>,
    tcp_port: u16,
) -> Result<u16, BridgeError> {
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
    use tokio::io::AsyncReadExt;
    const MAX_LAN_SYNC_LINE_BYTES: u64 = 65_536;
    let limited = (&mut stream).take(MAX_LAN_SYNC_LINE_BYTES);
    let mut reader = BufReader::new(limited);
    let mut line = String::new();
    let n = tokio::time::timeout(Duration::from_secs(3), reader.read_line(&mut line))
        .await
        .map_err(|_| BridgeError::Network("LAN sync read timeout".to_string()))?
        .map_err(|e| BridgeError::Network(format!("LAN sync read error: {e}")))?;
    if n == 0 {
        return Ok(());
    }
    if line.len() as u64 >= MAX_LAN_SYNC_LINE_BYTES && !line.ends_with('\n') {
        let msg = "ERR:LAN sync payload exceeds 64 KiB limit\n";
        let _ = stream.write_all(msg.as_bytes()).await;
        return Err(BridgeError::MalformedPayload(
            "LAN sync payload exceeds 64 KiB limit".to_string(),
        ));
    }
    let payload = line.trim().to_string();
    let now_verify = inner.current_unix_secs();
    let verified = match QrConfigSyncPayload::from_raw_and_verify(&payload, now_verify) {
        Ok(p) => p,
        Err(err) => {
            let msg = format!("ERR:{err}\n");
            let _ = stream.write_all(msg.as_bytes()).await;
            return Err(err.into());
        }
    };
    if verified.ed25519_pub == [0u8; 32] {
        let msg = "ERR:Unsigned LAN sync payload rejected — Ed25519 signature required\n";
        let _ = stream.write_all(msg.as_bytes()).await;
        let _ = stream.flush().await;
        let _ = stream.shutdown().await;
        return Err(BridgeError::Crypto(
            "Unsigned LAN sync payload rejected — Ed25519 signature required".to_string(),
        ));
    }
    let sender_pk_hex: String = verified
        .ed25519_pub
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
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
                let name_matches = approved_admin
                    .as_deref()
                    .map(|name| !name.is_empty() && name == inspected.dev_name)
                    .unwrap_or(false);
                if !name_matches {
                    let msg = "ERR:Unauthorized Admin — scan Admin QR code first\n";
                    let _ = stream.write_all(msg.as_bytes()).await;
                    let _ = stream.flush().await;
                    let _ = stream.shutdown().await;
                    return Err(BridgeError::Crypto(
                        "Unauthorized Admin — scan Admin QR code first".to_string(),
                    ));
                }
                let pinned_pk = inner
                    .last_sync_peer_id
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone();
                let group_pks = inner
                    .admin_auth
                    .read()
                    .unwrap_or_else(|p| p.into_inner())
                    .admin_group_pubkeys
                    .clone();
                let ct_eq = |a: &[u8], b: &[u8]| -> bool {
                    if a.len() != b.len() {
                        return false;
                    }
                    let mut diff = 0u8;
                    for (x, y) in a.iter().zip(b.iter()) {
                        diff |= x ^ y;
                    }
                    diff == 0
                };
                let has_pinned = pinned_pk
                    .as_deref()
                    .map(|p| p.len() == 64 && p.bytes().all(|b| b.is_ascii_hexdigit()))
                    .unwrap_or(false);
                let pk_matches_pinned = pinned_pk
                    .as_deref()
                    .map(|p| ct_eq(p.to_ascii_lowercase().as_bytes(), sender_pk_hex.as_bytes()))
                    .unwrap_or(false);
                let pk_matches_group = group_pks
                    .iter()
                    .any(|p| ct_eq(p.to_ascii_lowercase().as_bytes(), sender_pk_hex.as_bytes()));
                if (!has_pinned && group_pks.is_empty())
                    || (!pk_matches_pinned && !pk_matches_group)
                {
                    let msg =
                        "ERR:Unauthorized Admin key — Ed25519 public key not pinned or mismatch\n";
                    let _ = stream.write_all(msg.as_bytes()).await;
                    let _ = stream.flush().await;
                    let _ = stream.shutdown().await;
                    return Err(BridgeError::Crypto(
                        "Unauthorized Admin key — Ed25519 public key not pinned or mismatch"
                            .to_string(),
                    ));
                }
            } else {
                // Admin devices only accept incoming LAN config pushes from authorized group Admins
                // (never from supervised User devices in trusted_peers.json).
                let in_admin_group = inner
                    .admin_auth
                    .read()
                    .unwrap_or_else(|p| p.into_inner())
                    .admin_group_pubkeys
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case(&sender_pk_hex));
                if !in_admin_group {
                    let msg = "ERR:Unauthorized peer — only authorized Admin group members may push LAN config\n";
                    let _ = stream.write_all(msg.as_bytes()).await;
                    let _ = stream.flush().await;
                    let _ = stream.shutdown().await;
                    return Err(BridgeError::Crypto(
                        "Unauthorized peer — only authorized Admin group members may push LAN config"
                            .to_string(),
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
    let mut out = filter_lan_peers(
        peers,
        &revoked,
        &inner.dev_id_str(),
        onboarding_completed,
        now,
    );
    let own_dev_id = inner.dev_id_str();
    if let Ok(trusted) = inner.store.load_trusted_peers() {
        for tp in trusted {
            if tp.dev_id.is_empty()
                || tp.dev_id == own_dev_id
                || revoked.iter().any(|r| r == &tp.dev_id)
                || out.iter().any(|online| online.dev_id == tp.dev_id)
            {
                continue;
            }
            out.push(LanPeerDto {
                dev_id: tp.dev_id,
                dev_name: tp.dev_name,
                role: "user".to_string(),
                ip: tp.last_ip,
                port: 0,
                last_seen_secs_ago: now.saturating_sub(tp.paired_at_unix),
            });
        }
    }
    out.sort_by(|a, b| {
        let a_offline = a.port == 0;
        let b_offline = b.port == 0;
        a_offline
            .cmp(&b_offline)
            .then_with(|| a.last_seen_secs_ago.cmp(&b.last_seen_secs_ago))
            .then_with(|| a.dev_name.cmp(&b.dev_name))
    });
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
    let payload_line = format!("{}\n", exported.qr_json);
    let addr = SocketAddr::new(parsed_ip, target_port);
    let mut stream =
        std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(3)).map_err(|e| {
            BridgeError::Network(format!(
                "No response from {peer_name} ({peer_ip}:{target_port}) on Wi-Fi: {e}"
            ))
        })?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    stream
        .write_all(payload_line.as_bytes())
        .map_err(|e| BridgeError::Network(format!("Write error during sync: {e}")))?;

    let mut reader = std::io::BufReader::new(std::io::Read::take(&stream, 4096));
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

pub fn sync_if_needed_inner(
    inner: &Arc<EngineInner>,
) -> Result<Option<LanSyncResultDto>, BridgeError> {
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

    let trusted_peers = inner.store.load_trusted_peers().unwrap_or_default();
    if trusted_peers.is_empty() {
        return Ok(None);
    }
    let peers: Vec<_> = list_lan_peers_inner(inner)?
        .into_iter()
        .filter(|p| {
            trusted_peers.iter().any(|tp| {
                tp.dev_id.eq_ignore_ascii_case(&p.dev_id)
                    || tp.pk_hex.eq_ignore_ascii_case(&p.dev_id)
            })
        })
        .collect();
    if peers.is_empty() {
        return Ok(None);
    }
    let mut last_res: Option<LanSyncResultDto> = None;
    let mut first_err: Option<BridgeError> = None;
    for target in &peers {
        if target.port == 0 {
            continue;
        }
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
