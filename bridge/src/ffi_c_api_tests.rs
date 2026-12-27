use std::ptr;

use serde_json::{json, Value};
use tempfile::TempDir;

use super::*;

pub(super) fn call_ffi_raw(
    action_ptr: *const u8,
    action_len: u32,
    args_ptr: *const u8,
    args_len: u32,
) -> Value {
    let mut out_len: u32 = 0;
    // SAFETY: Test helper passes caller-provided pointers and a valid local `out_len` pointer.
    let ptr = unsafe {
        adsinkdns_ffi_json_call(action_ptr, action_len, args_ptr, args_len, &mut out_len)
    };
    assert!(!ptr.is_null());
    // SAFETY: `ptr` is non-null and `adsinkdns_ffi_json_call` initialized `out_len` bytes.
    let buf = unsafe { slice::from_raw_parts(ptr, out_len as usize) };
    let parsed: Value = serde_json::from_slice(buf).expect("invariant: valid JSON envelope");
    // SAFETY: `(ptr, out_len)` was returned by `adsinkdns_ffi_json_call` and is freed once.
    unsafe {
        adsinkdns_ffi_free_buf(ptr, out_len);
    }
    parsed
}

pub(super) fn call_ffi(action: &str, args: &Value) -> Value {
    let action_bytes = action.as_bytes();
    let args_bytes = serde_json::to_vec(args).expect("invariant: serialize FFI args");
    call_ffi_raw(
        action_bytes.as_ptr(),
        u32::try_from(action_bytes.len()).expect("invariant: action len fits u32"),
        args_bytes.as_ptr(),
        u32::try_from(args_bytes.len()).expect("invariant: args len fits u32"),
    )
}

pub(super) struct FfiEngineGuard {
    _dir: TempDir,
    engine_id: u64,
    sub_ids: Vec<u64>,
}

impl FfiEngineGuard {
    pub(super) fn new(device_name: &str) -> Self {
        let dir = TempDir::new().expect("invariant: create temp dir");
        let resp = call_ffi(
            "init",
            &json!({
                "data_dir": dir.path().to_string_lossy(),
                "device_name": device_name,
                "dns_port": 0
            }),
        );
        assert_eq!(resp["ok"], json!(true));
        let engine_id = resp["data"]["engine_id"]
            .as_u64()
            .expect("invariant: engine_id u64");
        Self {
            _dir: dir,
            engine_id,
            sub_ids: Vec::new(),
        }
    }

    pub(super) fn engine_id(&self) -> u64 {
        self.engine_id
    }

    pub(super) fn subscribe_stream(&mut self, stream: &str) -> u64 {
        let resp = call_ffi(
            "subscribe_stream",
            &json!({ "engine_id": self.engine_id, "stream": stream }),
        );
        assert_eq!(resp["ok"], json!(true));
        let sub_id = resp["data"]["sub_id"]
            .as_u64()
            .expect("invariant: sub_id u64");
        self.sub_ids.push(sub_id);
        sub_id
    }

    pub(super) fn set_clock_secs(&self, secs: u64) {
        set_engine_test_clock_secs(self.engine_id, Some(secs));
    }
}

impl Drop for FfiEngineGuard {
    fn drop(&mut self) {
        for sub_id in self.sub_ids.drain(..) {
            let resp = call_ffi("unsubscribe_stream", &json!({ "sub_id": sub_id }));
            debug_assert_eq!(resp["ok"], json!(true));
        }
        if has_engine_handle(self.engine_id) {
            let resp = call_ffi("shutdown", &json!({ "engine_id": self.engine_id }));
            debug_assert_eq!(resp["ok"], json!(true));
        }
    }
}

// --- Group A: Engine Lifecycle, Handle Isolation & C-ABI Error Boundaries ---

#[test]
fn ffi_init_returns_engine_id_and_initial_idle_state() {
    // Arrange
    let dir = TempDir::new().expect("invariant: create temp dir");
    let args = json!({
        "data_dir": dir.path().to_string_lossy(),
        "device_name": "Init-Node",
        "dns_port": 0
    });

    // Act
    let resp = call_ffi("init", &args);
    let engine_id = resp["data"]["engine_id"]
        .as_u64()
        .expect("invariant: engine_id u64");

    // Assert
    assert_eq!(resp["ok"], json!(true));
    assert!(engine_id > 0);
    assert!(has_engine_handle(engine_id));
    assert_eq!(resp["data"]["state"]["status"], json!("Idle"));
    let shut = call_ffi("shutdown", &json!({ "engine_id": engine_id }));
    assert_eq!(shut["ok"], json!(true));
}

#[test]
fn ffi_shutdown_returns_ok_true_and_removes_handle() {
    // Arrange
    let guard = FfiEngineGuard::new("Shutdown-Node");
    let engine_id = guard.engine_id();

    // Act
    let resp = call_ffi("shutdown", &json!({ "engine_id": engine_id }));

    // Assert
    assert_eq!(resp["ok"], json!(true));
    assert_eq!(resp["data"], json!(true));
    assert!(!has_engine_handle(engine_id));
}

#[test]
fn ffi_double_shutdown_is_idempotent_and_returns_ok_true() {
    // Arrange
    let guard = FfiEngineGuard::new("Double-Shutdown-Node");
    let engine_id = guard.engine_id();
    let first = call_ffi("shutdown", &json!({ "engine_id": engine_id }));
    assert_eq!(first["ok"], json!(true));

    // Act
    let second = call_ffi("shutdown", &json!({ "engine_id": engine_id }));

    // Assert
    assert_eq!(second["ok"], json!(true));
    assert_eq!(second["data"], json!(true));
    assert!(!has_engine_handle(engine_id));
}

#[test]
fn ffi_get_status_after_shutdown_returns_network_error() {
    // Arrange
    let guard = FfiEngineGuard::new("Post-Shutdown-Node");
    let engine_id = guard.engine_id();
    let shut = call_ffi("shutdown", &json!({ "engine_id": engine_id }));
    assert_eq!(shut["ok"], json!(true));

    // Act
    let status = call_ffi("get_status", &json!({ "engine_id": engine_id }));

    // Assert
    assert_eq!(status["ok"], json!(false));
    assert_eq!(status["error_kind"], json!("Network"));
    assert!(!has_engine_handle(engine_id));
}

#[test]
fn ffi_get_status_unknown_engine_id_returns_network_error() {
    // Arrange
    let unknown_id = 999_999_999_u64;

    // Act
    let resp = call_ffi("get_status", &json!({ "engine_id": unknown_id }));

    // Assert
    assert_eq!(resp["ok"], json!(false));
    assert_eq!(resp["error_kind"], json!("Network"));
}

#[test]
fn ffi_unsupported_action_returns_malformed_payload_error() {
    // Arrange
    let args = json!({});

    // Act
    let resp = call_ffi("nonexistent_action", &args);

    // Assert
    assert_eq!(resp["ok"], json!(false));
    assert_eq!(resp["error_kind"], json!("MalformedPayload"));
}

#[test]
fn ffi_null_action_pointer_returns_malformed_payload_error() {
    // Arrange
    let args_bytes = b"{}";

    // Act
    let resp = call_ffi_raw(
        ptr::null(),
        0,
        args_bytes.as_ptr(),
        u32::try_from(args_bytes.len()).expect("invariant: len fits u32"),
    );

    // Assert
    assert_eq!(resp["ok"], json!(false));
    assert_eq!(resp["error_kind"], json!("MalformedPayload"));
}

#[test]
fn ffi_invalid_utf8_action_returns_malformed_payload_error() {
    // Arrange
    let bad_action = [0xFF_u8, 0xFE_u8];
    let args_bytes = b"{}";

    // Act
    let resp = call_ffi_raw(
        bad_action.as_ptr(),
        u32::try_from(bad_action.len()).expect("invariant: len fits u32"),
        args_bytes.as_ptr(),
        u32::try_from(args_bytes.len()).expect("invariant: len fits u32"),
    );

    // Assert
    assert_eq!(resp["ok"], json!(false));
    assert_eq!(resp["error_kind"], json!("MalformedPayload"));
}

#[test]
fn ffi_malformed_json_args_returns_malformed_payload_error() {
    // Arrange
    let action_bytes = b"get_status";
    let bad_json = b"{invalid";

    // Act
    let resp = call_ffi_raw(
        action_bytes.as_ptr(),
        u32::try_from(action_bytes.len()).expect("invariant: len fits u32"),
        bad_json.as_ptr(),
        u32::try_from(bad_json.len()).expect("invariant: len fits u32"),
    );

    // Assert
    assert_eq!(resp["ok"], json!(false));
    assert_eq!(resp["error_kind"], json!("MalformedPayload"));
}

#[test]
fn ffi_init_missing_device_name_returns_malformed_payload_error() {
    // Arrange
    let dir = TempDir::new().expect("invariant: create temp dir");
    let args = json!({
        "data_dir": dir.path().to_string_lossy(),
        "dns_port": 0
    });

    // Act
    let resp = call_ffi("init", &args);

    // Assert
    assert_eq!(resp["ok"], json!(false));
    assert_eq!(resp["error_kind"], json!("MalformedPayload"));
}

// --- Group B: Streams, QR Creation & Diagnostics ---

#[test]
fn ffi_create_qr_payload_returns_device_name_and_signed_json() {
    // Arrange
    let guard = FfiEngineGuard::new("C-ABI-Node");

    // Act
    let resp = call_ffi(
        "create_qr_payload",
        &json!({ "engine_id": guard.engine_id() }),
    );

    // Assert
    assert_eq!(resp["ok"], json!(true));
    assert_eq!(resp["data"]["dev_name"], json!("C-ABI-Node"));
    assert!(!resp["data"]["raw_json"]
        .as_str()
        .expect("invariant: raw_json string")
        .is_empty());
    assert!(!resp["data"]["pk_hex"]
        .as_str()
        .expect("invariant: pk_hex string")
        .is_empty());
}

#[test]
fn ffi_test_dns_and_firewall_lan_ip_returns_direct_bypass() {
    // Arrange
    let guard = FfiEngineGuard::new("Diag-Node");

    // Act
    let resp = call_ffi(
        "test_dns_and_firewall",
        &json!({
            "engine_id": guard.engine_id(),
            "domain": "rust-lang.org",
            "dest_ip": "192.168.1.10",
            "app_id": "com.cabi.test",
            "foreground": true
        }),
    );

    // Assert
    assert_eq!(resp["ok"], json!(true));
    assert_eq!(resp["data"]["route_action"], json!("DirectBypass"));
    assert_eq!(resp["data"]["firewall_verdict"], json!("Allow"));
}

#[test]
fn ffi_subscribe_and_poll_network_logs_emits_diagnostic_event() {
    // Arrange
    let mut guard = FfiEngineGuard::new("Stream-Node");
    let sub_id = guard.subscribe_stream("network_logs");
    let diag = call_ffi(
        "test_dns_and_firewall",
        &json!({
            "engine_id": guard.engine_id(),
            "domain": "rust-lang.org",
            "dest_ip": "192.168.1.10",
            "app_id": "com.cabi.test",
            "foreground": true
        }),
    );
    assert_eq!(diag["ok"], json!(true));

    // Act
    let poll = call_ffi("poll_stream", &json!({ "sub_id": sub_id }));
    let events = poll["data"].as_array().expect("invariant: events array");

    // Assert
    assert_eq!(poll["ok"], json!(true));
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["domain"], json!("rust-lang.org"));
    assert_eq!(events[0]["dest_ip"], json!("192.168.1.10"));
    assert_eq!(events[0]["app_id"], json!("com.cabi.test"));
    assert_eq!(events[0]["action"], json!("Allow"));
}

#[test]
fn ffi_poll_stream_after_unsubscribe_returns_empty_array() {
    // Arrange
    let mut guard = FfiEngineGuard::new("Unsub-Node");
    let sub_id = guard.subscribe_stream("network_logs");
    let unsub = call_ffi("unsubscribe_stream", &json!({ "sub_id": sub_id }));
    assert_eq!(unsub["ok"], json!(true));
    let diag = call_ffi(
        "test_dns_and_firewall",
        &json!({
            "engine_id": guard.engine_id(),
            "domain": "rust-lang.org",
            "dest_ip": "192.168.1.10",
            "app_id": "com.cabi.test",
            "foreground": true
        }),
    );
    assert_eq!(diag["ok"], json!(true));

    // Act
    let poll = call_ffi("poll_stream", &json!({ "sub_id": sub_id }));
    let events = poll["data"].as_array().expect("invariant: events array");

    // Assert
    assert_eq!(poll["ok"], json!(true));
    assert!(events.is_empty());
}

#[test]
fn ffi_shutdown_purges_subscribed_stream_and_poll_returns_empty() {
    // Arrange
    let mut guard = FfiEngineGuard::new("Stream-Leak-Check");
    let sub_id = guard.subscribe_stream("network_logs");
    let shut = call_ffi("shutdown", &json!({ "engine_id": guard.engine_id() }));
    assert_eq!(shut["ok"], json!(true));

    // Act
    let poll = call_ffi("poll_stream", &json!({ "sub_id": sub_id }));
    let sub_still_registered = stream_subs()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .contains_key(&sub_id);

    // Assert
    assert_eq!(poll["ok"], json!(true));
    assert_eq!(poll["data"], json!([]));
    assert!(!sub_still_registered);
}

#[test]
fn ffi_subscribe_stream_unknown_kind_returns_malformed_payload_error() {
    // Arrange
    let guard = FfiEngineGuard::new("Bad-Stream-Node");

    // Act
    let resp = call_ffi(
        "subscribe_stream",
        &json!({ "engine_id": guard.engine_id(), "stream": "bogus" }),
    );

    // Assert
    assert_eq!(resp["ok"], json!(false));
    assert_eq!(resp["error_kind"], json!("MalformedPayload"));
}

// --- Group C: Dashboard, Filter Lists, Custom Rules & DNS Lookup ---

#[test]
fn ffi_get_dashboard_state_defaults_to_four_enabled_lists_and_zero_metrics() {
    // Arrange
    let guard = FfiEngineGuard::new("Dash-Default-Node");

    // Act
    let dash = call_ffi(
        "get_dashboard_state",
        &json!({ "engine_id": guard.engine_id() }),
    );

    // Assert
    assert_eq!(dash["ok"], json!(true));
    assert_eq!(dash["data"]["lan_sync_enabled"], json!(false));
    assert_eq!(dash["data"]["active_lists_count"], json!(4));
    assert_eq!(
        dash["data"]["filter_catalog"]
            .as_array()
            .expect("invariant: catalog array")
            .len(),
        14
    );
    assert_eq!(dash["data"]["total_queries"], json!(0));
    assert_eq!(dash["data"]["blocked_queries"], json!(0));
    assert_eq!(dash["data"]["block_rate_pct"], json!(0.0));
}

#[test]
fn ffi_toggle_filter_list_enables_fifth_catalog_entry() {
    // Arrange
    let guard = FfiEngineGuard::new("Toggle-List-Node");

    // Act
    let toggled = call_ffi(
        "toggle_filter_list",
        &json!({ "engine_id": guard.engine_id(), "id": 5, "enabled": true }),
    );

    // Assert
    assert_eq!(toggled["ok"], json!(true));
    assert_eq!(toggled["data"]["active_lists_count"], json!(5));
}

#[test]
fn ffi_toggle_filter_list_unknown_id_returns_malformed_payload_error() {
    // Arrange
    let guard = FfiEngineGuard::new("Unknown-List-Node");

    // Act
    let resp = call_ffi(
        "toggle_filter_list",
        &json!({ "engine_id": guard.engine_id(), "id": 999, "enabled": true }),
    );

    // Assert
    assert_eq!(resp["ok"], json!(false));
    assert_eq!(resp["error_kind"], json!("MalformedPayload"));
}

#[test]
fn ffi_add_custom_filter_url_https_increments_active_lists() {
    // Arrange
    let guard = FfiEngineGuard::new("Https-Filter-Node");

    // Act
    let resp = call_ffi(
        "add_custom_filter_or_rule",
        &json!({
            "engine_id": guard.engine_id(),
            "input": "https://adaway.org/hosts.txt"
        }),
    );

    // Assert
    assert_eq!(resp["ok"], json!(true));
    assert_eq!(resp["data"]["active_lists_count"], json!(5));
}

#[test]
fn ffi_add_custom_filter_url_http_rejected_as_malformed_payload() {
    // Arrange
    let guard = FfiEngineGuard::new("Http-Filter-Reject-Node");

    // Act
    let resp = call_ffi(
        "add_custom_filter_or_rule",
        &json!({
            "engine_id": guard.engine_id(),
            "input": "http://insecure.example/hosts.txt"
        }),
    );

    // Assert
    assert_eq!(resp["ok"], json!(false));
    assert_eq!(resp["error_kind"], json!("MalformedPayload"));
}

#[test]
fn ffi_dns_lookup_test_blocks_default_ref1_domain() {
    // Arrange
    let guard = FfiEngineGuard::new("Lookup-Ref1-Node");

    // Act
    let resp = call_ffi(
        "dns_lookup_test",
        &json!({
            "engine_id": guard.engine_id(),
            "domain": "googleads.g.doubleclick.net"
        }),
    );

    // Assert
    assert_eq!(resp["ok"], json!(true));
    assert_eq!(resp["data"]["blocked"], json!(true));
    assert_eq!(resp["data"]["rule_tag"], json!("REF #1"));
}

#[test]
fn ffi_add_custom_domain_rule_blocks_matching_dns_lookup() {
    // Arrange
    let guard = FfiEngineGuard::new("Custom-Domain-Node");
    let added = call_ffi(
        "add_custom_filter_or_rule",
        &json!({
            "engine_id": guard.engine_id(),
            "input": "telemetry.custom-app.io"
        }),
    );
    assert_eq!(added["ok"], json!(true));

    // Act
    let resp = call_ffi(
        "dns_lookup_test",
        &json!({
            "engine_id": guard.engine_id(),
            "domain": "telemetry.custom-app.io"
        }),
    );

    // Assert
    assert_eq!(resp["ok"], json!(true));
    assert_eq!(resp["data"]["blocked"], json!(true));
    assert_eq!(resp["data"]["rule_tag"], json!("Custom Rule"));
}

#[test]
fn ffi_dns_lookup_test_empty_domain_returns_malformed_payload_error() {
    // Arrange
    let guard = FfiEngineGuard::new("Empty-Domain-Node");

    // Act
    let resp = call_ffi(
        "dns_lookup_test",
        &json!({ "engine_id": guard.engine_id(), "domain": "" }),
    );

    // Assert
    assert_eq!(resp["ok"], json!(false));
    assert_eq!(resp["error_kind"], json!("MalformedPayload"));
}

#[test]
fn ffi_launch_at_startup_and_desired_shield_state_persist_across_restart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().to_string_lossy().to_string();

    // Session 1: enable startup + start protection, then shutdown (simulating reboot/crash)
    let init1 = call_ffi(
        "init",
        &json!({ "data_dir": data_dir, "device_name": "Restart-Node", "dns_port": 0 }),
    );
    assert_eq!(init1["ok"], json!(true));
    let id1 = init1["data"]["engine_id"].as_u64().expect("engine_id 1");

    let startup_on = call_ffi(
        "set_launch_at_startup",
        &json!({ "engine_id": id1, "enabled": true }),
    );
    assert_eq!(startup_on["ok"], json!(true));
    assert_eq!(startup_on["data"]["launch_at_startup"], json!(true));

    let started = call_ffi("start_protection", &json!({ "engine_id": id1 }));
    assert_eq!(started["ok"], json!(true));

    let _ = call_ffi("shutdown", &json!({ "engine_id": id1 }));

    // Session 2: reopen on same data_dir -> desired_shield_active & launch_at_startup preserved
    let init2 = call_ffi(
        "init",
        &json!({ "data_dir": data_dir, "device_name": "Restart-Node", "dns_port": 0 }),
    );
    assert_eq!(init2["ok"], json!(true));
    let id2 = init2["data"]["engine_id"].as_u64().expect("engine_id 2");

    let dash2 = call_ffi("get_dashboard_state", &json!({ "engine_id": id2 }));
    assert_eq!(dash2["ok"], json!(true));
    assert_eq!(dash2["data"]["launch_at_startup"], json!(true));
    assert_eq!(dash2["data"]["desired_shield_active"], json!(true));

    // Explicitly stop protection, then restart -> desired_shield_active must stay false
    let stopped = call_ffi("stop_protection", &json!({ "engine_id": id2 }));
    assert_eq!(stopped["ok"], json!(true));
    let _ = call_ffi("shutdown", &json!({ "engine_id": id2 }));

    let init3 = call_ffi(
        "init",
        &json!({ "data_dir": data_dir, "device_name": "Restart-Node", "dns_port": 0 }),
    );
    assert_eq!(init3["ok"], json!(true));
    let id3 = init3["data"]["engine_id"].as_u64().expect("engine_id 3");

    let dash3 = call_ffi("get_dashboard_state", &json!({ "engine_id": id3 }));
    assert_eq!(dash3["ok"], json!(true));
    assert_eq!(dash3["data"]["launch_at_startup"], json!(true));
    assert_eq!(dash3["data"]["desired_shield_active"], json!(false));

    let _ = call_ffi("shutdown", &json!({ "engine_id": id3 }));
}

#[test]
fn ffi_all_four_streams_subscribe_poll_unsubscribe_roundtrip() {
    let temp = TempDir::new().expect("tempdir");
    let data_dir = temp.path().to_string_lossy().to_string();
    let init = call_ffi(
        "init",
        &json!({ "data_dir": data_dir, "device_name": "Stream-Node", "dns_port": 0 }),
    );
    assert_eq!(init["ok"], json!(true));
    let id = init["data"]["engine_id"].as_u64().expect("engine_id");

    for stream_name in [
        "engine_state",
        "network_logs",
        "transfer_progress",
        "peer_messages",
    ] {
        let sub = call_ffi(
            "subscribe_stream",
            &json!({ "engine_id": id, "stream": stream_name }),
        );
        assert_eq!(sub["ok"], json!(true), "subscribe {stream_name} failed");
        let sub_id = sub["data"]["sub_id"].as_u64().expect("sub_id");

        let poll = call_ffi("poll_stream", &json!({ "sub_id": sub_id, "max_items": 16 }));
        assert_eq!(poll["ok"], json!(true), "poll {stream_name} failed");

        let unsub = call_ffi("unsubscribe_stream", &json!({ "sub_id": sub_id }));
        assert_eq!(unsub["ok"], json!(true), "unsubscribe {stream_name} failed");
    }

    let _ = call_ffi("shutdown", &json!({ "engine_id": id }));
}

#[test]
fn ffi_firewall_controls_and_dns_rule_lists_roundtrip() {
    let temp = TempDir::new().expect("tempdir");
    let data_dir = temp.path().to_string_lossy().to_string();
    let init = call_ffi(
        "init",
        &json!({ "data_dir": data_dir, "device_name": "Fw-Node", "dns_port": 0 }),
    );
    assert_eq!(init["ok"], json!(true));
    let id = init["data"]["engine_id"].as_u64().expect("engine_id");

    assert_eq!(
        call_ffi(
            "isolate_app",
            &json!({ "engine_id": id, "app_id": "com.example.tracker" })
        )["ok"],
        json!(true)
    );
    let denied = call_ffi(
        "assert_app_allowed",
        &json!({ "engine_id": id, "app_id": "com.example.tracker", "foreground": true }),
    );
    assert_eq!(denied["ok"], json!(false));

    assert_eq!(
        call_ffi(
            "grant_temp_allow",
            &json!({ "engine_id": id, "app_id": "com.example.tracker", "duration_secs": 30 })
        )["ok"],
        json!(true)
    );
    assert_eq!(
        call_ffi(
            "revoke_temp_allow",
            &json!({ "engine_id": id, "app_id": "com.example.tracker" })
        )["ok"],
        json!(true)
    );
    assert_eq!(
        call_ffi(
            "unisolate_app",
            &json!({ "engine_id": id, "app_id": "com.example.tracker" })
        )["ok"],
        json!(true)
    );
    assert_eq!(
        call_ffi(
            "set_wifi_only",
            &json!({ "engine_id": id, "app_id": "com.example.sync", "enabled": true })
        )["ok"],
        json!(true)
    );
    assert_eq!(
        call_ffi(
            "set_screen_off_cutoff",
            &json!({ "engine_id": id, "enabled": true })
        )["ok"],
        json!(true)
    );
    assert_eq!(
        call_ffi(
            "set_screen_state",
            &json!({ "engine_id": id, "is_on": true })
        )["ok"],
        json!(true)
    );
    assert_eq!(
        call_ffi(
            "set_kill_switch",
            &json!({ "engine_id": id, "armed": false })
        )["ok"],
        json!(true)
    );
    let fw_list = call_ffi("list_app_firewall_rules", &json!({ "engine_id": id }));
    assert_eq!(fw_list["ok"], json!(true));

    // DNS block & allow rule listing roundtrip
    assert_eq!(
        call_ffi(
            "add_dns_block_rule",
            &json!({ "engine_id": id, "domain": "ffi-block.example" })
        )["ok"],
        json!(true)
    );
    let blocks = call_ffi("list_dns_block_rules", &json!({ "engine_id": id }));
    assert_eq!(blocks["ok"], json!(true));
    assert_eq!(
        call_ffi(
            "remove_dns_block_rule",
            &json!({ "engine_id": id, "domain": "ffi-block.example" })
        )["ok"],
        json!(true)
    );

    assert_eq!(
        call_ffi(
            "add_dns_allow_rule",
            &json!({ "engine_id": id, "domain": "ffi-allow.example" })
        )["ok"],
        json!(true)
    );
    let allows = call_ffi("list_dns_allow_rules", &json!({ "engine_id": id }));
    assert_eq!(allows["ok"], json!(true));
    assert_eq!(
        call_ffi(
            "remove_dns_allow_rule",
            &json!({ "engine_id": id, "domain": "ffi-allow.example" })
        )["ok"],
        json!(true)
    );

    let _ = call_ffi("shutdown", &json!({ "engine_id": id }));
}

#[test]
fn ffi_air_gapped_capsule_pack_and_unpack_roundtrip() {
    let temp = TempDir::new().expect("tempdir");
    let data_dir = temp.path().to_string_lossy().to_string();
    let init = call_ffi(
        "init",
        &json!({ "data_dir": data_dir, "device_name": "Capsule-Node", "dns_port": 0 }),
    );
    assert_eq!(init["ok"], json!(true));
    let id = init["data"]["engine_id"].as_u64().expect("engine_id");

    let shared_key_hex = "ab".repeat(32);
    let payload_bytes = b"air-gapped-secret-payload".to_vec();

    let packed = call_ffi(
        "pack_air_gapped_capsule",
        &json!({
            "engine_id": id,
            "capsule_type": "config_backup",
            "data": payload_bytes,
            "shared_key_hex": shared_key_hex
        }),
    );
    assert_eq!(packed["ok"], json!(true));
    let capsule_json = packed["data"].as_str().expect("capsule_json");

    let unpacked = call_ffi(
        "unpack_air_gapped_capsule",
        &json!({
            "engine_id": id,
            "capsule_json": capsule_json,
            "shared_key_hex": shared_key_hex
        }),
    );
    assert_eq!(unpacked["ok"], json!(true));
    assert_eq!(unpacked["data"], json!(payload_bytes));

    let _ = call_ffi("shutdown", &json!({ "engine_id": id }));
}

#[test]
fn r1_bridge_locked_admin_cannot_be_overwritten_by_setup_admin_account() {
    let temp = TempDir::new().expect("tempdir");
    let data_dir = temp.path().to_string_lossy().to_string();
    let init = call_ffi(
        "init",
        &json!({ "data_dir": data_dir, "device_name": "Admin-Lock-Node", "dns_port": 0 }),
    );
    let id = init["data"]["engine_id"].as_u64().expect("engine_id");

    let setup1 = call_ffi(
        "setup_admin_account",
        &json!({
            "engine_id": id,
            "pseudo": "RealAdmin",
            "email": "real@example.org",
            "password": "RealPassword123!",
            "remember_unlock": false
        }),
    );
    assert_eq!(setup1["ok"], json!(true));

    let locked = call_ffi("lock_admin", &json!({ "engine_id": id }));
    assert_eq!(locked["ok"], json!(true));

    let overwrite = call_ffi(
        "setup_admin_account",
        &json!({
            "engine_id": id,
            "pseudo": "Attacker",
            "email": "evil@example.org",
            "password": "EvilPassword123!",
            "remember_unlock": true
        }),
    );
    assert_eq!(
        overwrite["ok"],
        json!(false),
        "setup_admin_account must fail when an Admin vault is already locked"
    );

    let _ = call_ffi("shutdown", &json!({ "engine_id": id }));
}

#[test]
fn r1_bridge_dns_lookup_test_respects_extended_safesearch_enabled() {
    let temp = TempDir::new().expect("tempdir");
    let data_dir = temp.path().to_string_lossy().to_string();
    let init = call_ffi(
        "init",
        &json!({ "data_dir": data_dir, "device_name": "SS-Node", "dns_port": 0 }),
    );
    let id = init["data"]["engine_id"].as_u64().expect("engine_id");

    assert_eq!(
        call_ffi(
            "set_safesearch_enabled",
            &json!({ "engine_id": id, "enabled": true })
        )["ok"],
        json!(true)
    );
    assert_eq!(
        call_ffi(
            "set_extended_safesearch_enabled",
            &json!({ "engine_id": id, "enabled": true })
        )["ok"],
        json!(true)
    );

    let res = call_ffi(
        "dns_lookup_test",
        &json!({ "engine_id": id, "domain": "www.youtube.com", "qtype": "A" }),
    );
    assert_eq!(res["ok"], json!(true));
    assert_eq!(
        res["data"]["rule_tag"],
        json!("SafeSearch"),
        "dns_lookup_test must rewrite www.youtube.com when extended_safesearch_enabled is true"
    );
    assert_eq!(res["data"]["resolved_ip"], json!("216.239.38.119"));

    let _ = call_ffi("shutdown", &json!({ "engine_id": id }));
}

#[test]
fn r1_bridge_ffi_rejects_invalid_network_type_and_theme_preference() {
    let temp = TempDir::new().expect("tempdir");
    let data_dir = temp.path().to_string_lossy().to_string();
    let init = call_ffi(
        "init",
        &json!({ "data_dir": data_dir, "device_name": "Strict-FFI", "dns_port": 0 }),
    );
    let id = init["data"]["engine_id"].as_u64().expect("engine_id");

    let bad_net = call_ffi(
        "set_network_type",
        &json!({ "engine_id": id, "net_type": "definitely_invalid_net" }),
    );
    assert_eq!(
        bad_net["ok"],
        json!(false),
        "set_network_type must reject unknown network types"
    );
    assert_eq!(bad_net["error_kind"], json!("MalformedPayload"));

    let bad_theme = call_ffi(
        "set_theme_preference",
        &json!({ "engine_id": id, "theme": "neon_rainbow_invalid" }),
    );
    assert_eq!(
        bad_theme["ok"],
        json!(false),
        "set_theme_preference must reject unknown theme values"
    );
    assert_eq!(bad_theme["error_kind"], json!("MalformedPayload"));

    let _ = call_ffi("shutdown", &json!({ "engine_id": id }));
}

#[test]
fn r1_bridge_admin_rejects_unpaired_lan_sync_push() {
    let admin_dir = TempDir::new().expect("admin tempdir");
    let rogue_dir = TempDir::new().expect("rogue tempdir");

    let admin_init = call_ffi(
        "init",
        &json!({ "data_dir": admin_dir.path().to_string_lossy(), "device_name": "Victim-Admin", "dns_port": 0 }),
    );
    let admin_id = admin_init["data"]["engine_id"].as_u64().expect("admin_id");
    assert_eq!(
        call_ffi(
            "set_lan_sync_enabled",
            &json!({ "engine_id": admin_id, "enabled": true })
        )["ok"],
        json!(true)
    );
    let exported = call_ffi(
        "config_sync_export",
        &json!({ "engine_id": admin_id, "include_settings": true }),
    );
    let victim_port = exported["data"]["lan_port"]
        .as_u64()
        .expect("victim lan_port");

    let rogue_init = call_ffi(
        "init",
        &json!({ "data_dir": rogue_dir.path().to_string_lossy(), "device_name": "Rogue-Admin", "dns_port": 0 }),
    );
    let rogue_id = rogue_init["data"]["engine_id"].as_u64().expect("rogue_id");
    assert_eq!(
        call_ffi(
            "add_custom_filter_or_rule",
            &json!({ "engine_id": rogue_id, "input": "rogue-injected.example" })
        )["ok"],
        json!(true)
    );

    let push_res = call_ffi(
        "send_config_to_lan_peer",
        &json!({
            "engine_id": rogue_id,
            "peer_id": "victim",
            "peer_name": "Victim-Admin",
            "peer_ip": "127.0.0.1",
            "peer_port": victim_port,
            "include_settings": true
        }),
    );
    assert_eq!(
        push_res["ok"],
        json!(false),
        "Admin device must reject unsolicited LAN sync push from an untrusted peer"
    );

    let _ = call_ffi("shutdown", &json!({ "engine_id": rogue_id }));
    let _ = call_ffi("shutdown", &json!({ "engine_id": admin_id }));
}
