use std::net::Ipv4Addr;

use serde_json::{json, Value};

use super::tests::{call_ffi, FfiEngineGuard};

const FIXED_TEST_UNIX_SECS: u64 = 1_700_000_000;

fn tamper_ps1_mac(sync_code: &str) -> String {
    let mut bytes = sync_code.as_bytes().to_vec();
    let idx = bytes
        .len()
        .checked_sub(5)
        .expect("invariant: PS1 length >= 5");
    bytes[idx] = match bytes[idx] {
        b'A' => b'B',
        _ => b'A',
    };
    String::from_utf8(bytes).expect("invariant: valid ASCII PS1")
}

// --- Group D: Config Sync Export, Inspect & Apply (Merge / Replace) ---

#[test]
fn ffi_config_sync_export_without_lan_omits_lan_ip_and_port() {
    // Arrange
    let guard = FfiEngineGuard::new("Export-No-Lan");
    guard.set_clock_secs(FIXED_TEST_UNIX_SECS);

    // Act
    let exported = call_ffi(
        "config_sync_export",
        &json!({ "engine_id": guard.engine_id() }),
    );
    let sync_code = exported["data"]["sync_code"]
        .as_str()
        .expect("invariant: sync_code string");

    // Assert
    assert_eq!(exported["ok"], json!(true));
    assert!(sync_code.starts_with("AD2:"));
    assert!(exported["data"]["lan_ip"].is_null());
    assert!(exported["data"]["lan_port"].is_null());
}

#[test]
fn ffi_config_sync_export_with_lan_enabled_includes_rfc1918_ip_and_port() {
    // Arrange
    let guard = FfiEngineGuard::new("Export-With-Lan");
    guard.set_clock_secs(FIXED_TEST_UNIX_SECS);
    let lan_on = call_ffi(
        "set_lan_sync_enabled",
        &json!({ "engine_id": guard.engine_id(), "enabled": true }),
    );
    assert_eq!(lan_on["ok"], json!(true));
    assert_eq!(lan_on["data"]["lan_sync_enabled"], json!(true));

    // Act
    let exported = call_ffi(
        "config_sync_export",
        &json!({ "engine_id": guard.engine_id() }),
    );
    let lan_ip_str = exported["data"]["lan_ip"]
        .as_str()
        .expect("invariant: lan_ip string");
    let parsed_ip: Ipv4Addr = lan_ip_str.parse().expect("invariant: valid IPv4 lan_ip");
    let lan_port = exported["data"]["lan_port"]
        .as_u64()
        .expect("invariant: lan_port u64");

    // Assert
    assert_eq!(exported["ok"], json!(true));
    assert!(parsed_ip.is_private());
    assert!(lan_port > 0);
}

#[test]
fn ffi_config_sync_inspect_reads_exported_ps1_payload() {
    // Arrange
    let source = FfiEngineGuard::new("Desktop-Windows-PC");
    source.set_clock_secs(FIXED_TEST_UNIX_SECS);
    let added = call_ffi(
        "add_custom_filter_or_rule",
        &json!({ "engine_id": source.engine_id(), "input": "telemetry.custom-app.io" }),
    );
    assert_eq!(added["ok"], json!(true));
    let exported = call_ffi(
        "config_sync_export",
        &json!({ "engine_id": source.engine_id() }),
    );
    assert_eq!(exported["ok"], json!(true));
    let sync_code = exported["data"]["sync_code"]
        .as_str()
        .expect("invariant: sync_code string");

    let target = FfiEngineGuard::new("Android-Phone");
    target.set_clock_secs(FIXED_TEST_UNIX_SECS);

    // Act
    let inspected = call_ffi(
        "config_sync_inspect",
        &json!({ "engine_id": target.engine_id(), "raw_payload": sync_code }),
    );

    // Assert
    assert_eq!(inspected["ok"], json!(true));
    assert_eq!(inspected["data"]["dev_name"], json!("Desktop-Windows-PC"));
    assert_eq!(inspected["data"]["ts"], json!(FIXED_TEST_UNIX_SECS));
    assert_eq!(
        inspected["data"]["custom_domains"],
        json!(["telemetry.custom-app.io"])
    );
}

#[test]
fn ffi_config_sync_apply_merge_preserves_local_and_adds_remote_domains() {
    // Arrange
    let source = FfiEngineGuard::new("Desktop-Merge-Src");
    source.set_clock_secs(FIXED_TEST_UNIX_SECS);
    let add_src = call_ffi(
        "add_custom_filter_or_rule",
        &json!({ "engine_id": source.engine_id(), "input": "telemetry.custom-app.io" }),
    );
    assert_eq!(add_src["ok"], json!(true));
    let exported = call_ffi(
        "config_sync_export",
        &json!({ "engine_id": source.engine_id() }),
    );
    let sync_code = exported["data"]["sync_code"]
        .as_str()
        .expect("invariant: sync_code string");

    let target = FfiEngineGuard::new("Android-Merge-Dst");
    target.set_clock_secs(FIXED_TEST_UNIX_SECS);
    let add_dst = call_ffi(
        "add_custom_filter_or_rule",
        &json!({ "engine_id": target.engine_id(), "input": "phone-only.example.com" }),
    );
    assert_eq!(add_dst["ok"], json!(true));

    // Act
    let merged = call_ffi(
        "config_sync_apply",
        &json!({
            "engine_id": target.engine_id(),
            "raw_payload": sync_code,
            "mode": "Merge"
        }),
    );
    let domains: Vec<&str> = merged["data"]["custom_domains"]
        .as_array()
        .expect("invariant: custom_domains array")
        .iter()
        .map(|entry| entry["domain"].as_str().expect("invariant: domain str"))
        .collect();

    // Assert
    assert_eq!(merged["ok"], json!(true));
    assert_eq!(domains.len(), 2);
    assert!(domains.contains(&"phone-only.example.com"));
    assert!(domains.contains(&"telemetry.custom-app.io"));
}

#[test]
fn ffi_config_sync_apply_replace_overwrites_local_custom_domains() {
    // Arrange
    let source = FfiEngineGuard::new("Desktop-Replace-Src");
    source.set_clock_secs(FIXED_TEST_UNIX_SECS);
    let add_src = call_ffi(
        "add_custom_filter_or_rule",
        &json!({ "engine_id": source.engine_id(), "input": "telemetry.custom-app.io" }),
    );
    assert_eq!(add_src["ok"], json!(true));
    let exported = call_ffi(
        "config_sync_export",
        &json!({ "engine_id": source.engine_id() }),
    );
    let sync_code = exported["data"]["sync_code"]
        .as_str()
        .expect("invariant: sync_code string");

    let target = FfiEngineGuard::new("Android-Replace-Dst");
    target.set_clock_secs(FIXED_TEST_UNIX_SECS);
    let add_dst = call_ffi(
        "add_custom_filter_or_rule",
        &json!({ "engine_id": target.engine_id(), "input": "phone-only.example.com" }),
    );
    assert_eq!(add_dst["ok"], json!(true));

    // Act
    let replaced = call_ffi(
        "config_sync_apply",
        &json!({
            "engine_id": target.engine_id(),
            "raw_payload": sync_code,
            "mode": "Replace"
        }),
    );
    let domains: Vec<&str> = replaced["data"]["custom_domains"]
        .as_array()
        .expect("invariant: custom_domains array")
        .iter()
        .map(|entry| entry["domain"].as_str().expect("invariant: domain str"))
        .collect();

    // Assert
    assert_eq!(replaced["ok"], json!(true));
    assert_eq!(domains, vec!["telemetry.custom-app.io"]);
}

#[test]
fn ffi_config_sync_apply_invalid_mode_returns_malformed_payload_error() {
    // Arrange
    let source = FfiEngineGuard::new("Invalid-Mode-Src");
    source.set_clock_secs(FIXED_TEST_UNIX_SECS);
    let exported = call_ffi(
        "config_sync_export",
        &json!({ "engine_id": source.engine_id() }),
    );
    let sync_code = exported["data"]["sync_code"]
        .as_str()
        .expect("invariant: sync_code string");

    let target = FfiEngineGuard::new("Invalid-Mode-Dst");
    target.set_clock_secs(FIXED_TEST_UNIX_SECS);

    // Act
    let resp = call_ffi(
        "config_sync_apply",
        &json!({
            "engine_id": target.engine_id(),
            "raw_payload": sync_code,
            "mode": "Append"
        }),
    );

    // Assert
    assert_eq!(resp["ok"], json!(false));
    assert_eq!(resp["error_kind"], json!("MalformedPayload"));
}

// --- Group E: Anti-Quishing Forbidden URI Schemes ---

#[test]
fn ffi_config_sync_inspect_rejects_http_uri() {
    // Arrange
    let guard = FfiEngineGuard::new("Quish-Http");

    // Act
    let resp = call_ffi(
        "config_sync_inspect",
        &json!({ "engine_id": guard.engine_id(), "raw_payload": "http://evil.example/payload" }),
    );

    // Assert
    assert_eq!(resp["ok"], json!(false));
    assert_eq!(resp["error_kind"], json!("MalformedPayload"));
}

#[test]
fn ffi_config_sync_inspect_rejects_https_uri() {
    // Arrange
    let guard = FfiEngineGuard::new("Quish-Https");

    // Act
    let resp = call_ffi(
        "config_sync_inspect",
        &json!({ "engine_id": guard.engine_id(), "raw_payload": "https://evil.example/payload" }),
    );

    // Assert
    assert_eq!(resp["ok"], json!(false));
    assert_eq!(resp["error_kind"], json!("MalformedPayload"));
}

#[test]
fn ffi_config_sync_inspect_rejects_javascript_uri() {
    // Arrange
    let guard = FfiEngineGuard::new("Quish-Js");

    // Act
    let resp = call_ffi(
        "config_sync_inspect",
        &json!({
            "engine_id": guard.engine_id(),
            "raw_payload": "javascript:alert(document.cookie)"
        }),
    );

    // Assert
    assert_eq!(resp["ok"], json!(false));
    assert_eq!(resp["error_kind"], json!("MalformedPayload"));
}

#[test]
fn ffi_config_sync_inspect_rejects_vbscript_uri() {
    // Arrange
    let guard = FfiEngineGuard::new("Quish-Vbs");

    // Act
    let resp = call_ffi(
        "config_sync_inspect",
        &json!({ "engine_id": guard.engine_id(), "raw_payload": "vbscript:msgbox(1)" }),
    );

    // Assert
    assert_eq!(resp["ok"], json!(false));
    assert_eq!(resp["error_kind"], json!("MalformedPayload"));
}

#[test]
fn ffi_config_sync_inspect_rejects_intent_uri() {
    // Arrange
    let guard = FfiEngineGuard::new("Quish-Intent");

    // Act
    let resp = call_ffi(
        "config_sync_inspect",
        &json!({
            "engine_id": guard.engine_id(),
            "raw_payload": "intent://scan/#Intent;scheme=zxing;end"
        }),
    );

    // Assert
    assert_eq!(resp["ok"], json!(false));
    assert_eq!(resp["error_kind"], json!("MalformedPayload"));
}

#[test]
fn ffi_config_sync_inspect_rejects_file_uri() {
    // Arrange
    let guard = FfiEngineGuard::new("Quish-File");

    // Act
    let resp = call_ffi(
        "config_sync_inspect",
        &json!({
            "engine_id": guard.engine_id(),
            "raw_payload": "file:///data/data/com.adsinkdns.app/identity.key"
        }),
    );

    // Assert
    assert_eq!(resp["ok"], json!(false));
    assert_eq!(resp["error_kind"], json!("MalformedPayload"));
}

#[test]
fn ffi_config_sync_inspect_rejects_tel_uri() {
    // Arrange
    let guard = FfiEngineGuard::new("Quish-Tel");

    // Act
    let resp = call_ffi(
        "config_sync_inspect",
        &json!({ "engine_id": guard.engine_id(), "raw_payload": "tel:+33123456789" }),
    );

    // Assert
    assert_eq!(resp["ok"], json!(false));
    assert_eq!(resp["error_kind"], json!("MalformedPayload"));
}

#[test]
fn ffi_config_sync_inspect_rejects_sms_uri() {
    // Arrange
    let guard = FfiEngineGuard::new("Quish-Sms");

    // Act
    let resp = call_ffi(
        "config_sync_inspect",
        &json!({ "engine_id": guard.engine_id(), "raw_payload": "sms:+33123456789" }),
    );

    // Assert
    assert_eq!(resp["ok"], json!(false));
    assert_eq!(resp["error_kind"], json!("MalformedPayload"));
}

#[test]
fn ffi_config_sync_inspect_rejects_mailto_uri() {
    // Arrange
    let guard = FfiEngineGuard::new("Quish-Mailto");

    // Act
    let resp = call_ffi(
        "config_sync_inspect",
        &json!({ "engine_id": guard.engine_id(), "raw_payload": "mailto:attacker@evil.example" }),
    );

    // Assert
    assert_eq!(resp["ok"], json!(false));
    assert_eq!(resp["error_kind"], json!("MalformedPayload"));
}

#[test]
fn ffi_config_sync_inspect_rejects_data_uri() {
    // Arrange
    let guard = FfiEngineGuard::new("Quish-Data");

    // Act
    let resp = call_ffi(
        "config_sync_inspect",
        &json!({
            "engine_id": guard.engine_id(),
            "raw_payload": "data:text/html,<script>evil()</script>"
        }),
    );

    // Assert
    assert_eq!(resp["ok"], json!(false));
    assert_eq!(resp["error_kind"], json!("MalformedPayload"));
}

// --- Group F: Cryptographic, Expiry & IP Validation Gates ---

#[test]
fn ffi_config_sync_inspect_rejects_tampered_qr_json_with_crypto_error() {
    // Arrange
    let guard = FfiEngineGuard::new("Tamper-Qr-Node");
    guard.set_clock_secs(FIXED_TEST_UNIX_SECS);
    let exported = call_ffi(
        "config_sync_export",
        &json!({ "engine_id": guard.engine_id() }),
    );
    let raw_qr = exported["data"]["qr_json"]
        .as_str()
        .expect("invariant: qr_json string");
    let mut parsed_qr: Value = serde_json::from_str(raw_qr).expect("invariant: parse qr_json");
    parsed_qr["dev_name"] = json!("Tampered-Attacker-PC");
    let tampered_qr = serde_json::to_string(&parsed_qr).expect("invariant: serialize qr_json");

    // Act
    let resp = call_ffi(
        "config_sync_inspect",
        &json!({ "engine_id": guard.engine_id(), "raw_payload": tampered_qr }),
    );

    // Assert
    assert_eq!(resp["ok"], json!(false));
    assert_eq!(resp["error_kind"], json!("Crypto"));
}

#[test]
fn ffi_config_sync_inspect_rejects_tampered_ps1_mac_with_crypto_error() {
    // Arrange
    let guard = FfiEngineGuard::new("Tamper-Ps1-Node");
    guard.set_clock_secs(FIXED_TEST_UNIX_SECS);
    let exported = call_ffi(
        "config_sync_export",
        &json!({ "engine_id": guard.engine_id() }),
    );
    let sync_code = exported["data"]["sync_code"]
        .as_str()
        .expect("invariant: sync_code string");
    let tampered_ps1 = tamper_ps1_mac(sync_code);

    // Act
    let resp = call_ffi(
        "config_sync_inspect",
        &json!({ "engine_id": guard.engine_id(), "raw_payload": tampered_ps1 }),
    );

    // Assert
    assert_eq!(resp["ok"], json!(false));
    assert_eq!(resp["error_kind"], json!("Crypto"));
}

#[test]
fn ffi_config_sync_inspect_rejects_empty_ps1_prefix_with_malformed_payload() {
    // Arrange
    let guard = FfiEngineGuard::new("Empty-Ps1-Node");

    // Act
    let resp = call_ffi(
        "config_sync_inspect",
        &json!({ "engine_id": guard.engine_id(), "raw_payload": "PS1:" }),
    );

    // Assert
    assert_eq!(resp["ok"], json!(false));
    assert_eq!(resp["error_kind"], json!("MalformedPayload"));
}

#[test]
fn ffi_config_sync_inspect_accepts_qr_json_at_exact_180s_boundary() {
    // Arrange
    let source = FfiEngineGuard::new("Boundary-180-Src");
    source.set_clock_secs(FIXED_TEST_UNIX_SECS);
    let exported = call_ffi(
        "config_sync_export",
        &json!({ "engine_id": source.engine_id() }),
    );
    let qr_json = exported["data"]["qr_json"]
        .as_str()
        .expect("invariant: qr_json string");

    let target = FfiEngineGuard::new("Boundary-180-Dst");
    target.set_clock_secs(FIXED_TEST_UNIX_SECS + 180);

    // Act
    let resp = call_ffi(
        "config_sync_inspect",
        &json!({ "engine_id": target.engine_id(), "raw_payload": qr_json }),
    );

    // Assert
    assert_eq!(resp["ok"], json!(true));
    assert_eq!(resp["data"]["ts"], json!(FIXED_TEST_UNIX_SECS));
}

#[test]
fn ffi_config_sync_inspect_rejects_expired_qr_json_at_181s_with_token_expired() {
    // Arrange
    let source = FfiEngineGuard::new("Boundary-181-Src");
    source.set_clock_secs(FIXED_TEST_UNIX_SECS);
    let exported = call_ffi(
        "config_sync_export",
        &json!({ "engine_id": source.engine_id() }),
    );
    let qr_json = exported["data"]["qr_json"]
        .as_str()
        .expect("invariant: qr_json string");

    let target = FfiEngineGuard::new("Boundary-181-Dst");
    target.set_clock_secs(FIXED_TEST_UNIX_SECS + 181);

    // Act
    let resp = call_ffi(
        "config_sync_inspect",
        &json!({ "engine_id": target.engine_id(), "raw_payload": qr_json }),
    );

    // Assert
    assert_eq!(resp["ok"], json!(false));
    assert_eq!(resp["error_kind"], json!("TokenExpired"));
}

#[test]
fn ffi_config_sync_inspect_rejects_public_lan_ip_with_malformed_payload() {
    // Arrange
    let guard = FfiEngineGuard::new("Public-Ip-Node");
    guard.set_clock_secs(FIXED_TEST_UNIX_SECS);
    let lan_on = call_ffi(
        "set_lan_sync_enabled",
        &json!({ "engine_id": guard.engine_id(), "enabled": true }),
    );
    assert_eq!(lan_on["ok"], json!(true));
    let exported = call_ffi(
        "config_sync_export",
        &json!({ "engine_id": guard.engine_id() }),
    );
    let raw_qr = exported["data"]["qr_json"]
        .as_str()
        .expect("invariant: qr_json string");
    let mut public_ip_qr: Value = serde_json::from_str(raw_qr).expect("invariant: parse qr_json");
    public_ip_qr["lan_ip"] = json!("8.8.8.8");
    let public_ip_str =
        serde_json::to_string(&public_ip_qr).expect("invariant: serialize public ip");

    // Act
    let resp = call_ffi(
        "config_sync_inspect",
        &json!({ "engine_id": guard.engine_id(), "raw_payload": public_ip_str }),
    );

    // Assert
    assert_eq!(resp["ok"], json!(false));
    assert_eq!(resp["error_kind"], json!("MalformedPayload"));
}

#[test]
fn ffi_send_config_to_lan_peer_fails_when_unreachable_and_succeeds_with_ack() {
    let sender = FfiEngineGuard::new("Sender-PC");
    let lan_on = call_ffi(
        "set_lan_sync_enabled",
        &json!({ "engine_id": sender.engine_id(), "enabled": true }),
    );
    assert_eq!(lan_on["ok"], json!(true));

    // Unreachable port must return Network error instead of faking success
    let fail_resp = call_ffi(
        "send_config_to_lan_peer",
        &json!({
            "engine_id": sender.engine_id(),
            "peer_ip": "127.0.0.1",
            "peer_port": 1,
            "peer_name": "Ghost-Phone",
            "peer_id": "ghost-id"
        }),
    );
    assert_eq!(fail_resp["ok"], json!(false));

    // Real TCP receiver returning OK:<hash>
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind mock peer");
    let port = listener.local_addr().expect("local_addr").port();
    let handle = std::thread::spawn(move || {
        use std::io::{BufRead, BufReader, Write};
        let (mut stream, _) = listener.accept().expect("accept");
        let mut reader = BufReader::new(&stream);
        let mut line = String::new();
        reader.read_line(&mut line).expect("read payload");
        let parsed: serde_json::Value =
            serde_json::from_str(line.trim()).expect("LAN TCP payload must be Ed25519-signed JSON");
        assert!(parsed["ed25519_pub"].is_string());
        assert!(parsed["sig"].is_string());
        stream.write_all(b"OK:mockhash\n").expect("write ack");
    });

    let ok_resp = call_ffi(
        "send_config_to_lan_peer",
        &json!({
            "engine_id": sender.engine_id(),
            "peer_ip": "127.0.0.1",
            "peer_port": port,
            "peer_name": "Pixel-8",
            "peer_id": "pixel-8-id"
        }),
    );
    handle.join().expect("join receiver");
    assert_eq!(ok_resp["ok"], json!(true));
    assert_eq!(ok_resp["data"]["peer_name"], json!("Pixel-8"));

    let dash = call_ffi(
        "get_dashboard_state",
        &json!({ "engine_id": sender.engine_id() }),
    );
    assert_eq!(dash["data"]["last_sync_peer_name"], json!("Pixel-8"));
    assert_eq!(dash["data"]["needs_sync"], json!(false));
}

#[test]
fn ffi_user_rejects_unpaired_lan_push_and_accepts_paired_admin_replace_push() {
    let admin = FfiEngineGuard::new("Gilles-PC");
    let user = FfiEngineGuard::new("Leo-Phone");

    assert_eq!(
        call_ffi(
            "set_device_role",
            &json!({ "engine_id": user.engine_id(), "role": "user" }),
        )["ok"],
        json!(true)
    );
    assert_eq!(
        call_ffi(
            "set_lan_sync_enabled",
            &json!({ "engine_id": user.engine_id(), "enabled": true }),
        )["ok"],
        json!(true)
    );
    assert_eq!(
        call_ffi(
            "set_lan_sync_enabled",
            &json!({ "engine_id": admin.engine_id(), "enabled": true }),
        )["ok"],
        json!(true)
    );

    let user_export = call_ffi(
        "config_sync_export",
        &json!({ "engine_id": user.engine_id() }),
    );
    let user_port = user_export["data"]["lan_port"]
        .as_u64()
        .expect("invariant: user lan_port");

    // 1) Before pairing/accepting Admin, User MUST reject incoming LAN push
    let unauthorized_push = call_ffi(
        "send_config_to_lan_peer",
        &json!({
            "engine_id": admin.engine_id(),
            "peer_ip": "127.0.0.1",
            "peer_port": user_port,
            "peer_name": "Leo-Phone",
            "peer_id": "leo-phone-id"
        }),
    );
    assert_eq!(unauthorized_push["ok"], json!(false));

    // 2) Admin adds a custom domain and exports; User explicitly accepts via config_sync_apply
    assert_eq!(
        call_ffi(
            "add_custom_filter_or_rule",
            &json!({ "engine_id": admin.engine_id(), "input": "ads.track-one.example" }),
        )["ok"],
        json!(true)
    );
    let admin_export = call_ffi(
        "config_sync_export",
        &json!({ "engine_id": admin.engine_id() }),
    );
    let admin_ps1 = admin_export["data"]["sync_code"]
        .as_str()
        .expect("invariant: admin sync_code");
    let apply_resp = call_ffi(
        "config_sync_apply",
        &json!({
            "engine_id": user.engine_id(),
            "raw_payload": admin_ps1,
            "mode": "replace"
        }),
    );
    assert_eq!(apply_resp["ok"], json!(true));
    assert_eq!(
        apply_resp["data"]["last_sync_peer_name"],
        json!("Gilles-PC")
    );
    assert_eq!(
        apply_resp["data"]["custom_domains"][0]["domain"],
        json!("ads.track-one.example")
    );

    // 3) Admin disables REF #2 filter list and pushes via LAN -> User disables REF #2 (replace mode)
    assert_eq!(
        call_ffi(
            "toggle_filter_list",
            &json!({ "engine_id": admin.engine_id(), "id": 2, "enabled": false }),
        )["ok"],
        json!(true)
    );
    let push_ok = call_ffi(
        "send_config_to_lan_peer",
        &json!({
            "engine_id": admin.engine_id(),
            "peer_ip": "127.0.0.1",
            "peer_port": user_port,
            "peer_name": "Leo-Phone",
            "peer_id": "leo-phone-id"
        }),
    );
    assert_eq!(push_ok["ok"], json!(true), "push_ok={push_ok}");

    let user_dash = call_ffi(
        "get_dashboard_state",
        &json!({ "engine_id": user.engine_id() }),
    );
    assert_eq!(
        user_dash["data"]["filter_catalog"][1]["enabled"],
        json!(false)
    );
}

#[test]
fn ffi_dispatch_rejects_unknown_action_and_missing_fields_without_panicking() {
    let unknown = call_ffi("non_existent_action_xyz", &json!({}));
    assert_eq!(unknown["ok"], json!(false));

    let missing_engine = call_ffi("reset_app_state", &json!({}));
    assert_eq!(missing_engine["ok"], json!(false));

    let missing_peer = call_ffi("revoke_lan_peer", &json!({ "engine_id": 999_999 }));
    assert_eq!(missing_peer["ok"], json!(false));
}

#[test]
fn ffi_dispatch_lan_revocation_clear_and_reset_roundtrip() {
    let guard = FfiEngineGuard::new("FFI-Roundtrip-Admin");
    let eid = guard.engine_id();

    let onboard = call_ffi(
        "set_onboarding_completed",
        &json!({ "engine_id": eid, "completed": true }),
    );
    assert_eq!(onboard["ok"], json!(true));

    let lan_on = call_ffi(
        "set_lan_sync_enabled",
        &json!({ "engine_id": eid, "enabled": true }),
    );
    assert_eq!(lan_on["ok"], json!(true));

    let revoked = call_ffi(
        "revoke_lan_peer",
        &json!({ "engine_id": eid, "peer_dev_id": "temp-phone-peer" }),
    );
    assert_eq!(revoked["ok"], json!(true));

    let cleared = call_ffi("clear_revoked_lan_peers", &json!({ "engine_id": eid }));
    assert_eq!(cleared["ok"], json!(true));
    assert!(cleared["data"].is_array());

    let wait_res = call_ffi(
        "wait_lan_peers_changed",
        &json!({ "engine_id": eid, "timeout_ms": 500 }),
    );
    assert_eq!(wait_res["ok"], json!(true));
    assert!(wait_res["data"]["changed"].is_boolean());
    assert!(wait_res["data"]["peers"].is_array());

    let reset = call_ffi("reset_app_state", &json!({ "engine_id": eid }));
    assert_eq!(reset["ok"], json!(true));
    assert_eq!(reset["data"]["onboarding_completed"], json!(false));
}
