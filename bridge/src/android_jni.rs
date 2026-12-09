//! Lightweight Android JNI bridge allowing the isolated `:vpn` process
//! (`AdSinkDnsVpnService`) to host the Rust DNS sinkhole directly without
//! launching the Flutter UI engine.

use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Mutex, OnceLock};

use jni::objects::{JClass, JString};
use jni::sys::{jint, jlong, jstring};
use jni::JNIEnv;
use serde_json::json;

use crate::api::AdSinkDnsEngine;
use crate::internal_helpers::global_runtime;

static NEXT_VPN_ENGINE_ID: AtomicI64 = AtomicI64::new(1);
static VPN_ENGINES: OnceLock<Mutex<HashMap<i64, AdSinkDnsEngine>>> = OnceLock::new();

fn vpn_engines() -> &'static Mutex<HashMap<i64, AdSinkDnsEngine>> {
    VPN_ENGINES.get_or_init(|| Mutex::new(HashMap::new()))
}

#[no_mangle]
pub extern "system" fn Java_com_adsinkdns_app_VpnRustBridge_nativeStartDnsEngine(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
    dns_port: jint,
) -> jlong {
    let Ok(dir_jstr) = env.get_string(&data_dir) else {
        return 0;
    };
    let dir_str: String = dir_jstr.into();
    let port = u16::try_from(dns_port).unwrap_or(15353);
    if port == 0 {
        return 0;
    }

    let rt = global_runtime();
    let engine = match rt.block_on(AdSinkDnsEngine::init_dns_only(
        dir_str,
        "AdSinkDNS-VPN".to_string(),
        port,
    )) {
        Ok(e) => e,
        Err(_) => return 0,
    };

    if rt.block_on(engine.start_protection()).is_err() {
        let _ = rt.block_on(engine.shutdown());
        return 0;
    }

    let id = NEXT_VPN_ENGINE_ID.fetch_add(1, Ordering::Relaxed);
    let mut map = vpn_engines()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    map.insert(id, engine);
    id
}

#[no_mangle]
pub extern "system" fn Java_com_adsinkdns_app_VpnRustBridge_nativeStopDnsEngine(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) {
    if handle <= 0 {
        return;
    }
    let removed = {
        let mut map = vpn_engines()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        map.remove(&handle)
    };
    if let Some(engine) = removed {
        let rt = global_runtime();
        // Shutdown stops DNS listeners cleanly without clearing persisted desired_shield_active.
        let _ = rt.block_on(engine.shutdown());
    }
}

#[no_mangle]
pub extern "system" fn Java_com_adsinkdns_app_VpnRustBridge_nativeGetMetricsJson(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jstring {
    let empty = || {
        env.new_string("{}")
            .map(|s| s.into_raw())
            .unwrap_or(std::ptr::null_mut())
    };
    if handle <= 0 {
        return empty();
    }

    let engine = {
        let map = vpn_engines()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        map.get(&handle).cloned()
    };
    let Some(engine) = engine else {
        return empty();
    };

    let rt = global_runtime();
    let Ok(dash) = rt.block_on(engine.get_dashboard_state()) else {
        return empty();
    };

    let payload = json!({
        "total_queries": dash.total_queries,
        "blocked_queries": dash.blocked_queries,
        "avg_latency_ms": dash.avg_latency_ms,
        "active_rules_count": dash.active_rules_count,
        "uptime_secs": dash.uptime_secs,
        "recent_logs": dash.recent_logs,
    })
    .to_string();

    env.new_string(payload)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}
