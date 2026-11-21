//! C-ABI JSON FFI Entrypoint for Dart (`dart:ffi` / `DynamicLibrary`).
//!
//! Exports two stable C-ABI functions:
//! - `privsuite_ffi_json_call(action_ptr, action_len, args_ptr, args_len, out_len) -> *mut u8`
//! - `privsuite_ffi_free_buf(ptr, len)`
//!
//! Every response is a UTF-8 JSON envelope:
//! - On success: `{"ok": true, "data": <value>}`
//! - On error:   `{"ok": false, "error_kind": "<VariantName>", "error": "<VariantName>: <msg>"}`
//!
//! Supported `action` names and JSON `args` payloads:
//! - `"init"`: `{"data_dir": String, "device_name": String, "dns_port": u16}` -> `{"engine_id": u64, "state": EngineStateDto}`
//! - `"start_protection"`: `{"engine_id": u64}` -> `EngineStateDto`
//! - `"stop_protection"`: `{"engine_id": u64}` -> `EngineStateDto`
//! - `"pause_protection"`: `{"engine_id": u64, "minutes": u32}` -> `EngineStateDto`
//! - `"pause_protection_for_millis"`: `{"engine_id": u64, "millis": u64}` -> `EngineStateDto`
//! - `"resume_protection"`: `{"engine_id": u64}` -> `EngineStateDto`
//! - `"get_status"`: `{"engine_id": u64}` -> `EngineStateDto`
//! - `"shutdown"`: `{"engine_id": u64}` -> `true`
//! - `"create_qr_payload"`: `{"engine_id": u64}` -> `QrPayloadDto`
//! - `"import_qr_payload"`: `{"engine_id": u64, "raw_json": String}` -> `PairingSessionDto`
//! - `"decode_qr_image_bytes"`: `{"engine_id": u64, "bytes": Vec<u8>}` -> `String`
//! - `"decode_qr_rgba"`: `{"engine_id": u64, "width": u32, "height": u32, "rgba": Vec<u8>}` -> `String`
//! - `"pack_air_gapped_capsule"`: `{"engine_id": u64, "capsule_type": String, "data": Vec<u8>, "shared_key_hex": String}` -> `String`
//! - `"unpack_air_gapped_capsule"`: `{"engine_id": u64, "capsule_json": String, "shared_key_hex": String}` -> `Vec<u8>`
//! - `"connect_peer_manual"`: `{"engine_id": u64, "ip": String, "port": u16}` -> `PairingSessionDto`
//! - `"submit_manual_sas"`: `{"engine_id": u64, "session_id": String, "code": String}` -> `PeerDto`
//! - `"confirm_sas"`: `{"engine_id": u64, "session_id": String, "matched": bool}` -> `PeerDto`
//! - `"list_trusted_peers"`: `{"engine_id": u64}` -> `Vec<PeerDto>`
//! - `"remove_trusted_peer"`: `{"engine_id": u64, "dev_id": String}` -> `bool`
//! - `"prepare_transfer_manifest"`: `{"engine_id": u64, "file_path": String}` -> `TransferManifestDto`
//! - `"send_file"`: `{"engine_id": u64, "peer_id": String, "file_path": String}` -> `String`
//! - `"respond_transfer"`: `{"engine_id": u64, "transfer_id": String, "accept": bool, "save_dir": String}` -> `true`
//! - `"pause_transfer"`: `{"engine_id": u64, "transfer_id": String}` -> `TransferProgressDto`
//! - `"resume_transfer"`: `{"engine_id": u64, "transfer_id": String}` -> `TransferProgressDto`
//! - `"inject_simulated_chunk_corruption_for_test"`: `{"engine_id": u64, "transfer_id": String, "chunk_index": u32}` -> `true`
//! - `"send_ephemeral_message"`: `{"engine_id": u64, "peer_id": String, "text": String, "ttl_secs": u64}` -> `PeerMessageDto`
//! - `"add_dns_block_rule"`: `{"engine_id": u64, "domain": String}` -> `true`
//! - `"add_dns_allow_rule"`: `{"engine_id": u64, "domain": String}` -> `true`
//! - `"remove_dns_block_rule"`: `{"engine_id": u64, "domain": String}` -> `bool`
//! - `"remove_dns_allow_rule"`: `{"engine_id": u64, "domain": String}` -> `bool`
//! - `"list_dns_block_rules"`: `{"engine_id": u64}` -> `Vec<String>`
//! - `"list_dns_allow_rules"`: `{"engine_id": u64}` -> `Vec<String>`
//! - `"test_dns_and_firewall"`: `{"engine_id": u64, "domain": String, "dest_ip": String, "app_id": String, "foreground": bool}` -> `DiagnosticResultDto`
//! - `"isolate_app"`: `{"engine_id": u64, "app_id": String}` -> `true`
//! - `"unisolate_app"`: `{"engine_id": u64, "app_id": String}` -> `true`
//! - `"set_wifi_only"`: `{"engine_id": u64, "app_id": String, "enabled": bool}` -> `true`
//! - `"grant_temp_allow"`: `{"engine_id": u64, "app_id": String, "duration_secs": u64}` -> `true`
//! - `"revoke_temp_allow"`: `{"engine_id": u64, "app_id": String}` -> `bool`
//! - `"set_screen_off_cutoff"`: `{"engine_id": u64, "enabled": bool}` -> `EngineStateDto`
//! - `"set_kill_switch"`: `{"engine_id": u64, "armed": bool}` -> `EngineStateDto`
//! - `"set_screen_state"`: `{"engine_id": u64, "is_on": bool}` -> `true`
//! - `"set_network_type"`: `{"engine_id": u64, "net_type": "UnmeteredWifi" | "MeteredCellular"}` -> `true`
//! - `"assert_app_allowed"`: `{"engine_id": u64, "app_id": String, "foreground": bool}` -> `true`
//! - `"list_app_firewall_rules"`: `{"engine_id": u64}` -> `Vec<AppFirewallRuleDto>`
//! - `"get_theme_preference"`: `{"engine_id": u64}` -> `"Dark" | "Light"`
//! - `"set_theme_preference"`: `{"engine_id": u64, "theme": "Dark" | "Light"}` -> `true`
//! - `"subscribe_stream"`: `{"engine_id": u64, "stream": "engine_state" | "network_logs" | "transfer_progress" | "peer_messages"}` -> `{"sub_id": u64}`
//! - `"poll_stream"`: `{"sub_id": u64, "max_items": u32}` -> `Vec<Value>`
//! - `"unsubscribe_stream"`: `{"sub_id": u64}` -> `true`

use std::collections::HashMap;
use std::slice;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use serde::Serialize;
use serde_json::{json, Value};
use tokio::sync::mpsc::Receiver;

use crate::api::{
    BridgeError, EngineStateDto, NetworkInterfaceType, NetworkLogEventDto, PeerMessageDto,
    PrivSuiteEngine, ThemeModePreference, TransferProgressDto,
};
use crate::internal_helpers::global_runtime;

static NEXT_HANDLE_ID: AtomicU64 = AtomicU64::new(1);
static ENGINE_HANDLES: OnceLock<Mutex<HashMap<u64, PrivSuiteEngine>>> = OnceLock::new();
static STREAM_SUBS: OnceLock<Mutex<HashMap<u64, FfiStreamReceiver>>> = OnceLock::new();

enum FfiStreamReceiver {
    EngineState(Receiver<EngineStateDto>),
    NetworkLogs(Receiver<NetworkLogEventDto>),
    TransferProgress(Receiver<TransferProgressDto>),
    PeerMessages(Receiver<PeerMessageDto>),
}

fn engine_handles() -> &'static Mutex<HashMap<u64, PrivSuiteEngine>> {
    ENGINE_HANDLES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn stream_subs() -> &'static Mutex<HashMap<u64, FfiStreamReceiver>> {
    STREAM_SUBS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn get_engine(engine_id: u64) -> Result<PrivSuiteEngine, BridgeError> {
    let map = engine_handles()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    map.get(&engine_id).cloned().ok_or_else(|| {
        BridgeError::Network(format!("Unknown or shut down engine handle: {engine_id}"))
    })
}

fn error_variant_tag(err: &BridgeError) -> &'static str {
    match err {
        BridgeError::Crypto(_) => "Crypto",
        BridgeError::AuthMismatch(_) => "AuthMismatch",
        BridgeError::TokenExpired(_) => "TokenExpired",
        BridgeError::MalformedPayload(_) => "MalformedPayload",
        BridgeError::Io(_) => "Io",
        BridgeError::Network(_) => "Network",
        BridgeError::FirewallBlocked(_) => "FirewallBlocked",
        BridgeError::Storage(_) => "Storage",
        BridgeError::RateLimited(_) => "RateLimited",
    }
}

fn ok_json<T: Serialize>(data: T) -> Result<Value, BridgeError> {
    let val = serde_json::to_value(data)
        .map_err(|e| BridgeError::MalformedPayload(format!("JSON serialize error: {e}")))?;
    Ok(json!({
        "ok": true,
        "data": val,
    }))
}

fn err_json(err: BridgeError) -> Value {
    let kind = error_variant_tag(&err);
    let display = err.to_string();
    json!({
        "ok": false,
        "error_kind": kind,
        "error": display,
    })
}

fn req_u64(args: &Value, key: &str) -> Result<u64, BridgeError> {
    args.get(key)
        .and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
        })
        .ok_or_else(|| BridgeError::MalformedPayload(format!("Missing or invalid u64 field '{key}'")))
}

fn req_u32(args: &Value, key: &str) -> Result<u32, BridgeError> {
    let raw = req_u64(args, key)?;
    u32::try_from(raw)
        .map_err(|_| BridgeError::MalformedPayload(format!("Field '{key}' out of u32 range")))
}

fn req_u16(args: &Value, key: &str) -> Result<u16, BridgeError> {
    let raw = req_u64(args, key)?;
    u16::try_from(raw)
        .map_err(|_| BridgeError::MalformedPayload(format!("Field '{key}' out of u16 range")))
}

fn req_bool(args: &Value, key: &str) -> Result<bool, BridgeError> {
    args.get(key)
        .and_then(Value::as_bool)
        .ok_or_else(|| BridgeError::MalformedPayload(format!("Missing or invalid bool field '{key}'")))
}

fn req_str(args: &Value, key: &str) -> Result<String, BridgeError> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| {
            BridgeError::MalformedPayload(format!("Missing or invalid string field '{key}'"))
        })
}

fn req_bytes(args: &Value, key: &str) -> Result<Vec<u8>, BridgeError> {
    let arr = args
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| BridgeError::MalformedPayload(format!("Missing byte array field '{key}'")))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let b = item
            .as_u64()
            .and_then(|v| u8::try_from(v).ok())
            .ok_or_else(|| {
                BridgeError::MalformedPayload(format!("Invalid byte element in '{key}'"))
            })?;
        out.push(b);
    }
    Ok(out)
}

fn dispatch_ffi_action(action: &str, args: Value) -> Result<Value, BridgeError> {
    let rt = global_runtime();

    match action {
        "init" => {
            let data_dir = req_str(&args, "data_dir")?;
            let device_name = req_str(&args, "device_name")?;
            let dns_port = req_u16(&args, "dns_port")?;
            let engine = rt.block_on(PrivSuiteEngine::init(data_dir, device_name, dns_port))?;
            let state = rt.block_on(engine.get_status());
            let engine_id = NEXT_HANDLE_ID.fetch_add(1, Ordering::Relaxed);
            engine_handles()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .insert(engine_id, engine);
            ok_json(json!({
                "engine_id": engine_id,
                "state": state,
            }))
        }
        "start_protection" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let state = rt.block_on(engine.start_protection())?;
            ok_json(state)
        }
        "stop_protection" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let state = rt.block_on(engine.stop_protection())?;
            ok_json(state)
        }
        "pause_protection" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let minutes = req_u32(&args, "minutes")?;
            let state = rt.block_on(engine.pause_protection(minutes))?;
            ok_json(state)
        }
        "pause_protection_for_millis" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let millis = req_u64(&args, "millis")?;
            let state = rt.block_on(engine.pause_protection_for_millis(millis))?;
            ok_json(state)
        }
        "resume_protection" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let state = rt.block_on(engine.resume_protection())?;
            ok_json(state)
        }
        "get_status" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let state = rt.block_on(engine.get_status());
            ok_json(state)
        }
        "shutdown" => {
            let engine_id = req_u64(&args, "engine_id")?;
            let maybe_engine = {
                let map = engine_handles()
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                map.get(&engine_id).cloned()
            };
            if let Some(engine) = maybe_engine {
                rt.block_on(engine.shutdown())?;
            }
            ok_json(true)
        }
        "create_qr_payload" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let qr = rt.block_on(engine.create_qr_payload())?;
            ok_json(qr)
        }
        "import_qr_payload" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let raw_json = req_str(&args, "raw_json")?;
            let session = rt.block_on(engine.import_qr_payload(raw_json))?;
            ok_json(session)
        }
        "decode_qr_image_bytes" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let bytes = req_bytes(&args, "bytes")?;
            let decoded = rt.block_on(engine.decode_qr_image_bytes(bytes))?;
            ok_json(decoded)
        }
        "decode_qr_rgba" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let width = req_u32(&args, "width")?;
            let height = req_u32(&args, "height")?;
            let rgba = req_bytes(&args, "rgba")?;
            let decoded = rt.block_on(engine.decode_qr_rgba(width, height, rgba))?;
            ok_json(decoded)
        }
        "pack_air_gapped_capsule" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let capsule_type = req_str(&args, "capsule_type")?;
            let data = req_bytes(&args, "data")?;
            let shared_key_hex = req_str(&args, "shared_key_hex")?;
            let json_str =
                rt.block_on(engine.pack_air_gapped_capsule(capsule_type, data, shared_key_hex))?;
            ok_json(json_str)
        }
        "unpack_air_gapped_capsule" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let capsule_json = req_str(&args, "capsule_json")?;
            let shared_key_hex = req_str(&args, "shared_key_hex")?;
            let bytes =
                rt.block_on(engine.unpack_air_gapped_capsule(capsule_json, shared_key_hex))?;
            ok_json(bytes)
        }
        "connect_peer_manual" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let ip = req_str(&args, "ip")?;
            let port = req_u16(&args, "port")?;
            let session = rt.block_on(engine.connect_peer_manual(ip, port))?;
            ok_json(session)
        }
        "submit_manual_sas" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let session_id = req_str(&args, "session_id")?;
            let code = req_str(&args, "code")?;
            let peer = rt.block_on(engine.submit_manual_sas(session_id, code))?;
            ok_json(peer)
        }
        "confirm_sas" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let session_id = req_str(&args, "session_id")?;
            let matched = req_bool(&args, "matched")?;
            let peer = rt.block_on(engine.confirm_sas(session_id, matched))?;
            ok_json(peer)
        }
        "list_trusted_peers" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let peers = rt.block_on(engine.list_trusted_peers())?;
            ok_json(peers)
        }
        "remove_trusted_peer" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let dev_id = req_str(&args, "dev_id")?;
            let removed = rt.block_on(engine.remove_trusted_peer(dev_id))?;
            ok_json(removed)
        }
        "prepare_transfer_manifest" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let file_path = req_str(&args, "file_path")?;
            let manifest = rt.block_on(engine.prepare_transfer_manifest(file_path))?;
            ok_json(manifest)
        }
        "send_file" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let peer_id = req_str(&args, "peer_id")?;
            let file_path = req_str(&args, "file_path")?;
            let tx_id = rt.block_on(engine.send_file(peer_id, file_path))?;
            ok_json(tx_id)
        }
        "respond_transfer" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let transfer_id = req_str(&args, "transfer_id")?;
            let accept = req_bool(&args, "accept")?;
            let save_dir = req_str(&args, "save_dir")?;
            rt.block_on(engine.respond_transfer(transfer_id, accept, save_dir))?;
            ok_json(true)
        }
        "pause_transfer" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let transfer_id = req_str(&args, "transfer_id")?;
            let prog = rt.block_on(engine.pause_transfer(transfer_id))?;
            ok_json(prog)
        }
        "resume_transfer" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let transfer_id = req_str(&args, "transfer_id")?;
            let prog = rt.block_on(engine.resume_transfer(transfer_id))?;
            ok_json(prog)
        }
        "inject_simulated_chunk_corruption_for_test" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let transfer_id = req_str(&args, "transfer_id")?;
            let chunk_index = req_u32(&args, "chunk_index")?;
            rt.block_on(
                engine.inject_simulated_chunk_corruption_for_test(transfer_id, chunk_index),
            )?;
            ok_json(true)
        }
        "send_ephemeral_message" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let peer_id = req_str(&args, "peer_id")?;
            let text = req_str(&args, "text")?;
            let ttl_secs = req_u64(&args, "ttl_secs")?;
            let msg = rt.block_on(engine.send_ephemeral_message(peer_id, text, ttl_secs))?;
            ok_json(msg)
        }
        "add_dns_block_rule" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let domain = req_str(&args, "domain")?;
            rt.block_on(engine.add_dns_block_rule(domain))?;
            ok_json(true)
        }
        "add_dns_allow_rule" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let domain = req_str(&args, "domain")?;
            rt.block_on(engine.add_dns_allow_rule(domain))?;
            ok_json(true)
        }
        "remove_dns_block_rule" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let domain = req_str(&args, "domain")?;
            let removed = rt.block_on(engine.remove_dns_block_rule(domain))?;
            ok_json(removed)
        }
        "remove_dns_allow_rule" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let domain = req_str(&args, "domain")?;
            let removed = rt.block_on(engine.remove_dns_allow_rule(domain))?;
            ok_json(removed)
        }
        "list_dns_block_rules" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let rules = rt.block_on(engine.list_dns_block_rules())?;
            ok_json(rules)
        }
        "list_dns_allow_rules" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let rules = rt.block_on(engine.list_dns_allow_rules())?;
            ok_json(rules)
        }
        "test_dns_and_firewall" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let domain = req_str(&args, "domain")?;
            let dest_ip = req_str(&args, "dest_ip")?;
            let app_id = req_str(&args, "app_id")?;
            let foreground = req_bool(&args, "foreground")?;
            let diag =
                rt.block_on(engine.test_dns_and_firewall(domain, dest_ip, app_id, foreground))?;
            ok_json(diag)
        }
        "isolate_app" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let app_id = req_str(&args, "app_id")?;
            rt.block_on(engine.isolate_app(app_id))?;
            ok_json(true)
        }
        "unisolate_app" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let app_id = req_str(&args, "app_id")?;
            rt.block_on(engine.unisolate_app(app_id))?;
            ok_json(true)
        }
        "set_wifi_only" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let app_id = req_str(&args, "app_id")?;
            let enabled = req_bool(&args, "enabled")?;
            rt.block_on(engine.set_wifi_only(app_id, enabled))?;
            ok_json(true)
        }
        "grant_temp_allow" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let app_id = req_str(&args, "app_id")?;
            let duration_secs = req_u64(&args, "duration_secs")?;
            rt.block_on(engine.grant_temp_allow(app_id, duration_secs))?;
            ok_json(true)
        }
        "revoke_temp_allow" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let app_id = req_str(&args, "app_id")?;
            let removed = rt.block_on(engine.revoke_temp_allow(app_id))?;
            ok_json(removed)
        }
        "set_screen_off_cutoff" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let enabled = req_bool(&args, "enabled")?;
            let state = rt.block_on(engine.set_screen_off_cutoff(enabled))?;
            ok_json(state)
        }
        "set_kill_switch" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let armed = req_bool(&args, "armed")?;
            let state = rt.block_on(engine.set_kill_switch(armed))?;
            ok_json(state)
        }
        "set_screen_state" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let is_on = req_bool(&args, "is_on")?;
            rt.block_on(engine.set_screen_state(is_on))?;
            ok_json(true)
        }
        "set_network_type" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let raw = req_str(&args, "net_type")?;
            let net_type = match raw.to_ascii_lowercase().as_str() {
                "meteredcellular" | "metered_cellular" | "cellular" => {
                    NetworkInterfaceType::MeteredCellular
                }
                _ => NetworkInterfaceType::UnmeteredWifi,
            };
            rt.block_on(engine.set_network_type(net_type))?;
            ok_json(true)
        }
        "assert_app_allowed" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let app_id = req_str(&args, "app_id")?;
            let foreground = req_bool(&args, "foreground")?;
            rt.block_on(engine.assert_app_allowed(app_id, foreground))?;
            ok_json(true)
        }
        "list_app_firewall_rules" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let rules = rt.block_on(engine.list_app_firewall_rules())?;
            ok_json(rules)
        }
        "get_theme_preference" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let theme = rt.block_on(engine.get_theme_preference())?;
            ok_json(theme)
        }
        "set_theme_preference" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let raw = req_str(&args, "theme")?;
            let theme = match raw.to_ascii_lowercase().as_str() {
                "light" | "blanc" => ThemeModePreference::Light,
                _ => ThemeModePreference::Dark,
            };
            rt.block_on(engine.set_theme_preference(theme))?;
            ok_json(true)
        }
        "subscribe_stream" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let stream_kind = req_str(&args, "stream")?;
            let receiver = match stream_kind.as_str() {
                "engine_state" => FfiStreamReceiver::EngineState(
                    rt.block_on(engine.subscribe_engine_state_channel())?,
                ),
                "network_logs" => FfiStreamReceiver::NetworkLogs(
                    rt.block_on(engine.subscribe_network_logs_channel())?,
                ),
                "transfer_progress" => FfiStreamReceiver::TransferProgress(
                    rt.block_on(engine.subscribe_transfer_progress_channel())?,
                ),
                "peer_messages" => FfiStreamReceiver::PeerMessages(
                    rt.block_on(engine.subscribe_peer_messages_channel())?,
                ),
                other => {
                    return Err(BridgeError::MalformedPayload(format!(
                        "Unknown stream kind: {other}"
                    )))
                }
            };
            let sub_id = NEXT_HANDLE_ID.fetch_add(1, Ordering::Relaxed);
            stream_subs()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .insert(sub_id, receiver);
            ok_json(json!({ "sub_id": sub_id }))
        }
        "poll_stream" => {
            let sub_id = req_u64(&args, "sub_id")?;
            let max_items = args
                .get("max_items")
                .and_then(Value::as_u64)
                .unwrap_or(64)
                .clamp(1, 512);
            let mut subs = stream_subs()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(rx) = subs.get_mut(&sub_id) else {
                return ok_json(Vec::<Value>::new());
            };
            let mut items = Vec::new();
            for _ in 0..max_items {
                match rx {
                    FfiStreamReceiver::EngineState(r) => match r.try_recv() {
                        Ok(item) => {
                            if let Ok(v) = serde_json::to_value(item) {
                                items.push(v);
                            }
                        }
                        Err(_) => break,
                    },
                    FfiStreamReceiver::NetworkLogs(r) => match r.try_recv() {
                        Ok(item) => {
                            if let Ok(v) = serde_json::to_value(item) {
                                items.push(v);
                            }
                        }
                        Err(_) => break,
                    },
                    FfiStreamReceiver::TransferProgress(r) => match r.try_recv() {
                        Ok(item) => {
                            if let Ok(v) = serde_json::to_value(item) {
                                items.push(v);
                            }
                        }
                        Err(_) => break,
                    },
                    FfiStreamReceiver::PeerMessages(r) => match r.try_recv() {
                        Ok(item) => {
                            if let Ok(v) = serde_json::to_value(item) {
                                items.push(v);
                            }
                        }
                        Err(_) => break,
                    },
                }
            }
            ok_json(items)
        }
        "unsubscribe_stream" => {
            let sub_id = req_u64(&args, "sub_id")?;
            stream_subs()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove(&sub_id);
            ok_json(true)
        }
        "get_dashboard_state" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let state = rt.block_on(engine.get_dashboard_state())?;
            ok_json(state)
        }
        "toggle_filter_list" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let id = req_u16(&args, "id")?;
            let enabled = req_bool(&args, "enabled")?;
            let state = rt.block_on(engine.toggle_filter_list(id, enabled))?;
            ok_json(state)
        }
        "add_custom_filter_or_rule" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let input = args
                .get("input")
                .or_else(|| args.get("value"))
                .or_else(|| args.get("rule"))
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| {
                    BridgeError::MalformedPayload(
                        "Missing or invalid string field 'input'".to_string(),
                    )
                })?;
            let state = rt.block_on(engine.add_custom_filter_or_rule(input))?;
            ok_json(state)
        }
        "toggle_custom_filter_or_rule" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let target = req_str(&args, "target")?;
            let enabled = req_bool(&args, "enabled")?;
            let state = rt.block_on(engine.toggle_custom_filter_or_rule(target, enabled))?;
            ok_json(state)
        }
        "remove_custom_filter_or_rule" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let target = req_str(&args, "target")?;
            let state = rt.block_on(engine.remove_custom_filter_or_rule(target))?;
            ok_json(state)
        }
        "set_lan_sync_enabled" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let enabled = req_bool(&args, "enabled")?;
            let state = rt.block_on(engine.set_lan_sync_enabled(enabled))?;
            ok_json(state)
        }
        "set_safesearch_enabled" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let enabled = req_bool(&args, "enabled")?;
            let state = rt.block_on(engine.set_safesearch_enabled(enabled))?;
            ok_json(state)
        }
        "dns_lookup_test" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let domain = req_str(&args, "domain")?;
            let qtype = args
                .get("qtype")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let res = rt.block_on(engine.dns_lookup_test(domain, qtype))?;
            ok_json(res)
        }
        "config_sync_export" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let include_settings = args
                .get("include_settings")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let exported = rt.block_on(engine.config_sync_export(include_settings))?;
            ok_json(exported)
        }
        "config_sync_inspect" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let raw_payload = args
                .get("raw_payload")
                .or_else(|| args.get("payload"))
                .or_else(|| args.get("code"))
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| {
                    BridgeError::MalformedPayload(
                        "Missing or invalid string field 'raw_payload'".to_string(),
                    )
                })?;
            let inspected = rt.block_on(engine.config_sync_inspect(raw_payload))?;
            ok_json(inspected)
        }
        "config_sync_apply" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let raw_payload = args
                .get("raw_payload")
                .or_else(|| args.get("payload"))
                .or_else(|| args.get("code"))
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| {
                    BridgeError::MalformedPayload(
                        "Missing or invalid string field 'raw_payload'".to_string(),
                    )
                })?;
            let mode = args
                .get("mode")
                .and_then(Value::as_str)
                .unwrap_or("Merge")
                .to_owned();
            let state = rt.block_on(engine.config_sync_apply(raw_payload, mode))?;
            ok_json(state)
        }
        other => Err(BridgeError::MalformedPayload(format!(
            "Unsupported FFI action: {other}"
        ))),
    }
}

/// C-ABI JSON call entrypoint for `dart:ffi`.
///
/// # Safety
/// - `action_ptr` must point to `action_len` readable bytes.
/// - `args_ptr` must point to `args_len` readable bytes (or be null when `args_len == 0`).
/// - `out_len` must be a valid writable pointer to a `u32`.
/// - The returned buffer must be freed with [`privsuite_ffi_free_buf`].
#[no_mangle]
pub unsafe extern "C" fn privsuite_ffi_json_call(
    action_ptr: *const u8,
    action_len: u32,
    args_ptr: *const u8,
    args_len: u32,
    out_len: *mut u32,
) -> *mut u8 {
    let response_value = (|| -> Result<Value, BridgeError> {
        if action_ptr.is_null() {
            return Err(BridgeError::MalformedPayload(
                "action_ptr cannot be null".to_string(),
            ));
        }
        let action_bytes = unsafe { slice::from_raw_parts(action_ptr, action_len as usize) };
        let action = std::str::from_utf8(action_bytes)
            .map_err(|e| BridgeError::MalformedPayload(format!("Invalid UTF-8 action: {e}")))?;

        let args_val: Value = if args_ptr.is_null() || args_len == 0 {
            json!({})
        } else {
            let args_bytes = unsafe { slice::from_raw_parts(args_ptr, args_len as usize) };
            serde_json::from_slice(args_bytes)
                .map_err(|e| BridgeError::MalformedPayload(format!("Invalid JSON args: {e}")))?
        };

        dispatch_ffi_action(action, args_val)
    })();

    let envelope = match response_value {
        Ok(val) => val,
        Err(err) => err_json(err),
    };

    let mut bytes = serde_json::to_vec(&envelope)
        .unwrap_or_else(|_| b"{\"ok\":false,\"error_kind\":\"MalformedPayload\",\"error\":\"MalformedPayload: serialization failure\"}".to_vec());
    bytes.shrink_to_fit();
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    if !out_len.is_null() {
        unsafe {
            *out_len = len;
        }
    }
    let ptr = bytes.as_mut_ptr();
    std::mem::forget(bytes);
    ptr
}

/// Frees a byte buffer returned by [`privsuite_ffi_json_call`].
///
/// # Safety
/// `ptr` and `len` must match a buffer previously allocated by [`privsuite_ffi_json_call`].
#[no_mangle]
pub unsafe extern "C" fn privsuite_ffi_free_buf(ptr: *mut u8, len: u32) {
    if !ptr.is_null() && len > 0 {
        let len_usize = len as usize;
        unsafe {
            let _ = Vec::from_raw_parts(ptr, len_usize, len_usize);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn call_ffi(action: &str, args: &Value) -> Value {
        let action_bytes = action.as_bytes();
        let args_bytes = serde_json::to_vec(args).expect("serialize args");
        let mut out_len: u32 = 0;
        let ptr = unsafe {
            privsuite_ffi_json_call(
                action_bytes.as_ptr(),
                action_bytes.len() as u32,
                args_bytes.as_ptr(),
                args_bytes.len() as u32,
                &mut out_len as *mut u32,
            )
        };
        assert!(!ptr.is_null());
        let slice = unsafe { slice::from_raw_parts(ptr, out_len as usize) };
        let parsed: Value = serde_json::from_slice(slice).expect("parse ffi response");
        unsafe {
            privsuite_ffi_free_buf(ptr, out_len);
        }
        parsed
    }

    #[test]
    fn test_c_abi_ffi_roundtrip_and_streams() {
        let dir = TempDir::new().expect("temp dir");
        let init_resp = call_ffi(
            "init",
            &json!({
                "data_dir": dir.path().to_string_lossy(),
                "device_name": "C-ABI-Node",
                "dns_port": 0
            }),
        );
        assert_eq!(init_resp["ok"], json!(true));
        let engine_id = init_resp["data"]["engine_id"]
            .as_u64()
            .expect("engine_id u64");

        let sub_resp = call_ffi(
            "subscribe_stream",
            &json!({
                "engine_id": engine_id,
                "stream": "network_logs"
            }),
        );
        assert_eq!(sub_resp["ok"], json!(true));
        let sub_id = sub_resp["data"]["sub_id"].as_u64().expect("sub_id");

        let qr_resp = call_ffi("create_qr_payload", &json!({ "engine_id": engine_id }));
        assert_eq!(qr_resp["ok"], json!(true));
        assert_eq!(qr_resp["data"]["dev_name"], json!("C-ABI-Node"));

        let diag_resp = call_ffi(
            "test_dns_and_firewall",
            &json!({
                "engine_id": engine_id,
                "domain": "rust-lang.org",
                "dest_ip": "192.168.1.10",
                "app_id": "com.cabi.test",
                "foreground": true
            }),
        );
        assert_eq!(diag_resp["ok"], json!(true));
        assert_eq!(diag_resp["data"]["route_action"], json!("DirectBypass"));

        let poll_resp = call_ffi("poll_stream", &json!({ "sub_id": sub_id }));
        assert_eq!(poll_resp["ok"], json!(true));
        assert_eq!(
            poll_resp["data"].as_array().expect("events array").len(),
            1
        );

        let _ = call_ffi("unsubscribe_stream", &json!({ "sub_id": sub_id }));
        let shut_resp = call_ffi("shutdown", &json!({ "engine_id": engine_id }));
        assert_eq!(shut_resp["ok"], json!(true));
    }

    #[test]
    fn test_v02_ffi_actions_dashboard_filter_lists_lan_opt_in_and_config_sync() {
        let dir = TempDir::new().expect("temp dir");
        let init_resp = call_ffi(
            "init",
            &json!({
                "data_dir": dir.path().to_string_lossy(),
                "device_name": "Desktop-Windows-PC",
                "dns_port": 0
            }),
        );
        assert_eq!(init_resp["ok"], json!(true));
        let engine_id = init_resp["data"]["engine_id"]
            .as_u64()
            .expect("engine_id u64");

        // 1. Default dashboard state has lan_sync_enabled = false and 4 enabled catalog lists
        let dash = call_ffi("get_dashboard_state", &json!({ "engine_id": engine_id }));
        assert_eq!(dash["ok"], json!(true));
        assert_eq!(dash["data"]["lan_sync_enabled"], json!(false));
        assert_eq!(dash["data"]["active_lists_count"], json!(4));
        assert_eq!(
            dash["data"]["filter_catalog"]
                .as_array()
                .expect("catalog")
                .len(),
            5
        );

        // 2. Toggle REF #5 on
        let toggled = call_ffi(
            "toggle_filter_list",
            &json!({ "engine_id": engine_id, "id": 5, "enabled": true }),
        );
        assert_eq!(toggled["ok"], json!(true));
        assert_eq!(toggled["data"]["active_lists_count"], json!(5));

        // 3. Add custom filter URL and custom domain rule
        let added_url = call_ffi(
            "add_custom_filter_or_rule",
            &json!({ "engine_id": engine_id, "input": "https://adaway.org/hosts.txt" }),
        );
        assert_eq!(added_url["ok"], json!(true));
        assert_eq!(added_url["data"]["active_lists_count"], json!(6));

        let added_dom = call_ffi(
            "add_custom_filter_or_rule",
            &json!({ "engine_id": engine_id, "input": "telemetry.custom-app.io" }),
        );
        assert_eq!(added_dom["ok"], json!(true));

        // 4. DNS lookup test records into metrics & ring buffer
        let lookup_blocked = call_ffi(
            "dns_lookup_test",
            &json!({ "engine_id": engine_id, "domain": "googleads.g.doubleclick.net" }),
        );
        assert_eq!(lookup_blocked["ok"], json!(true));
        assert_eq!(lookup_blocked["data"]["blocked"], json!(true));
        assert_eq!(lookup_blocked["data"]["rule_tag"], json!("REF #1"));

        let lookup_custom = call_ffi(
            "dns_lookup_test",
            &json!({ "engine_id": engine_id, "domain": "telemetry.custom-app.io" }),
        );
        assert_eq!(lookup_custom["ok"], json!(true));
        assert_eq!(lookup_custom["data"]["blocked"], json!(true));
        assert_eq!(lookup_custom["data"]["rule_tag"], json!("Custom Rule"));

        // 5. Export Config Sync (with lan_sync_enabled = false -> lan_ip is null)
        let exported = call_ffi("config_sync_export", &json!({ "engine_id": engine_id }));
        assert_eq!(exported["ok"], json!(true));
        let sync_code = exported["data"]["sync_code"]
            .as_str()
            .expect("sync_code")
            .to_string();
        assert!(sync_code.starts_with("PS1:"));
        assert!(exported["data"]["lan_ip"].is_null());

        // 6. Enable LAN sync -> export includes RFC 1918 lan_ip
        let lan_on = call_ffi(
            "set_lan_sync_enabled",
            &json!({ "engine_id": engine_id, "enabled": true }),
        );
        assert_eq!(lan_on["ok"], json!(true));
        assert_eq!(lan_on["data"]["lan_sync_enabled"], json!(true));

        // 7. Inspect & apply PS1 sync code on a second engine in Merge and Replace modes
        let dir2 = TempDir::new().expect("temp dir 2");
        let init2 = call_ffi(
            "init",
            &json!({
                "data_dir": dir2.path().to_string_lossy(),
                "device_name": "Android-Phone",
                "dns_port": 0
            }),
        );
        let engine2 = init2["data"]["engine_id"].as_u64().expect("engine2");

        let _ = call_ffi(
            "add_custom_filter_or_rule",
            &json!({ "engine_id": engine2, "input": "phone-only.example.com" }),
        );
        let _ = call_ffi(
            "toggle_filter_list",
            &json!({ "engine_id": engine2, "id": 2, "enabled": false }),
        );

        let inspected = call_ffi(
            "config_sync_inspect",
            &json!({ "engine_id": engine2, "raw_payload": sync_code }),
        );
        assert_eq!(inspected["ok"], json!(true));
        assert_eq!(inspected["data"]["dev_name"], json!("Desktop-Windows-PC"));

        // Merge mode keeps phone-only.example.com and adds telemetry.custom-app.io
        let merged = call_ffi(
            "config_sync_apply",
            &json!({
                "engine_id": engine2,
                "raw_payload": sync_code,
                "mode": "Merge"
            }),
        );
        assert_eq!(merged["ok"], json!(true));
        assert_eq!(
            merged["data"]["custom_domains"]
                .as_array()
                .expect("custom_domains")
                .len(),
            2
        );

        // Replace mode replaces with PC's exact 1 custom domain
        let replaced = call_ffi(
            "config_sync_apply",
            &json!({
                "engine_id": engine2,
                "raw_payload": sync_code,
                "mode": "Replace"
            }),
        );
        assert_eq!(replaced["ok"], json!(true));
        assert_eq!(
            replaced["data"]["custom_domains"]
                .as_array()
                .expect("custom_domains")
                .len(),
            1
        );

        // Anti-quishing rejection over FFI
        let quish = call_ffi(
            "config_sync_inspect",
            &json!({
                "engine_id": engine2,
                "raw_payload": "https://evil-phishing.example/login"
            }),
        );
        assert_eq!(quish["ok"], json!(false));

        let _ = call_ffi("shutdown", &json!({ "engine_id": engine_id }));
        let _ = call_ffi("shutdown", &json!({ "engine_id": engine2 }));
    }

    #[test]
    fn test_qr_and_ps1_strict_gating_matrix_one_by_one() {
        let dir = TempDir::new().expect("temp dir");
        let init_resp = call_ffi(
            "init",
            &json!({
                "data_dir": dir.path().to_string_lossy(),
                "device_name": "Gating-Node",
                "dns_port": 0
            }),
        );
        let engine_id = init_resp["data"]["engine_id"].as_u64().expect("engine_id");

        // Case 1: Fresh engine has 0 queries, 0 blocked, 0.0% block rate, lan_sync_enabled = false
        let dash0 = call_ffi("get_dashboard_state", &json!({ "engine_id": engine_id }));
        assert_eq!(dash0["data"]["total_queries"], json!(0));
        assert_eq!(dash0["data"]["blocked_queries"], json!(0));
        assert_eq!(dash0["data"]["block_rate_pct"], json!(0.0));
        assert_eq!(dash0["data"]["lan_sync_enabled"], json!(false));

        // Case 2: Export when lan_sync_enabled is false MUST omit lan_ip & lan_port
        let exp_no_lan = call_ffi("config_sync_export", &json!({ "engine_id": engine_id }));
        assert!(exp_no_lan["data"]["lan_ip"].is_null());
        assert!(exp_no_lan["data"]["lan_port"].is_null());

        // Case 3: Export when lan_sync_enabled is true MUST include RFC 1918 lan_ip & lan_port
        let _ = call_ffi(
            "set_lan_sync_enabled",
            &json!({ "engine_id": engine_id, "enabled": true }),
        );
        let exp_lan = call_ffi("config_sync_export", &json!({ "engine_id": engine_id }));
        assert_eq!(exp_lan["data"]["lan_ip"], json!("192.168.1.42"));
        assert!(exp_lan["data"]["lan_port"].as_u64().unwrap_or(0) > 0);

        // Case 4: Every forbidden OWASP Anti-Quishing URI scheme is rejected 1-by-1
        for bad_uri in [
            "http://evil.example/payload",
            "https://evil.example/payload",
            "javascript:alert(document.cookie)",
            "vbscript:msgbox(1)",
            "intent://scan/#Intent;scheme=zxing;end",
            "file:///data/data/com.privsuite.app/identity.key",
            "tel:+33123456789",
            "sms:+33123456789",
            "mailto:attacker@evil.example",
            "data:text/html,<script>evil()</script>",
        ] {
            let res = call_ffi(
                "config_sync_inspect",
                &json!({ "engine_id": engine_id, "raw_payload": bad_uri }),
            );
            assert_eq!(
                res["ok"],
                json!(false),
                "URI scheme must be rejected: {bad_uri}"
            );
            assert_eq!(res["error_kind"], json!("MalformedPayload"));
        }

        // Case 5: Tampered signature in QR JSON must be rejected with Crypto error
        let valid_qr_json = exp_lan["data"]["qr_json"]
            .as_str()
            .expect("qr_json")
            .to_string();
        let mut parsed_qr: Value = serde_json::from_str(&valid_qr_json).expect("parse qr_json");
        parsed_qr["dev_name"] = json!("Tampered-Attacker-PC");
        let tampered_qr_str = serde_json::to_string(&parsed_qr).expect("serialize tampered");
        let tampered_res = call_ffi(
            "config_sync_inspect",
            &json!({ "engine_id": engine_id, "raw_payload": tampered_qr_str }),
        );
        assert_eq!(tampered_res["ok"], json!(false));
        assert_eq!(tampered_res["error_kind"], json!("Crypto"));

        // Case 6: Expired QR JSON (ts - 300s > 180s window) must be rejected with TokenExpired
        let mut expired_qr: Value = serde_json::from_str(&valid_qr_json).expect("parse qr_json");
        let old_ts = expired_qr["ts"].as_u64().expect("ts").saturating_sub(300);
        expired_qr["ts"] = json!(old_ts);
        let expired_str = serde_json::to_string(&expired_qr).expect("serialize expired");
        let expired_res = call_ffi(
            "config_sync_inspect",
            &json!({ "engine_id": engine_id, "raw_payload": expired_str }),
        );
        assert_eq!(expired_res["ok"], json!(false));
        assert_eq!(expired_res["error_kind"], json!("TokenExpired"));

        // Case 7: Non-RFC1918 public lan_ip (e.g. 8.8.8.8) in QR JSON must be rejected
        let mut public_ip_qr: Value = serde_json::from_str(&valid_qr_json).expect("parse qr_json");
        public_ip_qr["lan_ip"] = json!("8.8.8.8");
        let public_ip_str = serde_json::to_string(&public_ip_qr).expect("serialize public ip");
        let public_ip_res = call_ffi(
            "config_sync_inspect",
            &json!({ "engine_id": engine_id, "raw_payload": public_ip_str }),
        );
        assert_eq!(public_ip_res["ok"], json!(false));
        assert_eq!(public_ip_res["error_kind"], json!("MalformedPayload"));

        let _ = call_ffi("shutdown", &json!({ "engine_id": engine_id }));
    }
}
