use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use tokio::sync::{mpsc, Notify};

use adsinkdns_core::dns::{DnsVerdict, SafeSearchEngine};
use adsinkdns_core::firewall::{
    AppState, BlockReason, NetworkInterfaceType as CoreNetType, PolicyVerdict,
};
use adsinkdns_core::net::{LanRouteFilter, RouteAction};

use crate::api::dto::{
    AppFirewallRuleDto, BridgeError, DiagnosticResultDto, EngineStateDto, NetworkInterfaceType,
    NetworkLogEventDto, PeerMessageDto, ThemeModePreference, TransferProgressDto,
};

use super::{
    global_runtime, now_unix_ms, now_unix_secs, EngineInner, LogSubscriberEntry,
    CONTROL_CHANNEL_CAPACITY, LOSSY_LOG_CHANNEL_CAPACITY, MESSAGE_CHANNEL_CAPACITY,
    PROGRESS_CHANNEL_CAPACITY,
};

pub fn add_dns_block_rule_inner(
    inner: &Arc<EngineInner>,
    domain: String,
) -> Result<(), BridgeError> {
    inner.ensure_not_shutdown()?;
    inner.ensure_policy_writable()?;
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
    inner.ensure_policy_writable()?;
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
    inner.ensure_policy_writable()?;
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
    inner.ensure_policy_writable()?;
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

pub fn set_screen_state_inner(inner: &Arc<EngineInner>, is_on: bool) -> Result<(), BridgeError> {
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

pub(super) fn qtype_num_to_label(qtype: u16) -> String {
    match qtype {
        1 => "A".to_string(),
        28 => "AAAA".to_string(),
        16 => "TXT".to_string(),
        5 => "CNAME".to_string(),
        15 => "MX".to_string(),
        _ => format!("TYPE{qtype}"),
    }
}

pub(super) fn qtype_label_to_num(label: &str) -> u16 {
    match label.trim().to_ascii_uppercase().as_str() {
        "AAAA" => 28,
        "TXT" => 16,
        "CNAME" => 5,
        "MX" => 15,
        _ => 1,
    }
}
