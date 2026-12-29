//! C-ABI JSON FFI Entrypoint for Dart (`dart:ffi` / `DynamicLibrary`).
//!
//! Exports two stable C-ABI functions:
//! - `adsinkdns_ffi_json_call(action_ptr, action_len, args_ptr, args_len, out_len) -> *mut u8`
//! - `adsinkdns_ffi_free_buf(ptr, len)`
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
    AdSinkDnsEngine, BridgeError, EngineStateDto, NetworkInterfaceType, NetworkLogEventDto,
    PeerMessageDto, ThemeModePreference, TransferProgressDto,
};
use crate::internal_helpers::global_runtime;

static NEXT_HANDLE_ID: AtomicU64 = AtomicU64::new(1);
static ENGINE_HANDLES: OnceLock<Mutex<HashMap<u64, AdSinkDnsEngine>>> = OnceLock::new();
static STREAM_SUBS: OnceLock<Mutex<HashMap<u64, StreamSubEntry>>> = OnceLock::new();

struct StreamSubEntry {
    engine_id: u64,
    receiver: FfiStreamReceiver,
}

enum FfiStreamReceiver {
    EngineState(Receiver<EngineStateDto>),
    NetworkLogs(Receiver<NetworkLogEventDto>),
    TransferProgress(Receiver<TransferProgressDto>),
    PeerMessages(Receiver<PeerMessageDto>),
}

fn engine_handles() -> &'static Mutex<HashMap<u64, AdSinkDnsEngine>> {
    ENGINE_HANDLES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn stream_subs() -> &'static Mutex<HashMap<u64, StreamSubEntry>> {
    STREAM_SUBS.get_or_init(|| Mutex::new(HashMap::new()))
}

#[cfg(test)]
pub(crate) fn has_engine_handle(engine_id: u64) -> bool {
    engine_handles()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .contains_key(&engine_id)
}

#[cfg(test)]
pub(crate) fn set_engine_test_clock_secs(engine_id: u64, secs: Option<u64>) {
    if let Ok(engine) = get_engine(engine_id) {
        let ms = secs.map(|s| s.saturating_mul(1000)).unwrap_or(0);
        engine
            .inner
            .test_clock_override_ms
            .store(ms, Ordering::SeqCst);
    }
}

fn get_engine(engine_id: u64) -> Result<AdSinkDnsEngine, BridgeError> {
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
        .ok_or_else(|| {
            BridgeError::MalformedPayload(format!("Missing or invalid u64 field '{key}'"))
        })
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
    args.get(key).and_then(Value::as_bool).ok_or_else(|| {
        BridgeError::MalformedPayload(format!("Missing or invalid bool field '{key}'"))
    })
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
    let arr = args.get(key).and_then(Value::as_array).ok_or_else(|| {
        BridgeError::MalformedPayload(format!("Missing byte array field '{key}'"))
    })?;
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
            let engine = rt.block_on(AdSinkDnsEngine::init(data_dir, device_name, dns_port))?;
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
                let mut map = engine_handles()
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                map.remove(&engine_id)
            };
            {
                let mut subs = stream_subs()
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                subs.retain(|_, entry| entry.engine_id != engine_id);
            }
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
                "unmeteredwifi" | "unmetered_wifi" | "wifi" => NetworkInterfaceType::UnmeteredWifi,
                other => {
                    return Err(BridgeError::MalformedPayload(format!(
                        "Unknown network type: {other}"
                    )))
                }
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
                "dark" | "noir" => ThemeModePreference::Dark,
                other => {
                    return Err(BridgeError::MalformedPayload(format!(
                        "Unknown theme preference: {other}"
                    )))
                }
            };
            rt.block_on(engine.set_theme_preference(theme))?;
            ok_json(true)
        }
        "subscribe_stream" => {
            let engine_id = req_u64(&args, "engine_id")?;
            let engine = get_engine(engine_id)?;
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
                .insert(
                    sub_id,
                    StreamSubEntry {
                        engine_id,
                        receiver,
                    },
                );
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
            let Some(entry) = subs.get_mut(&sub_id) else {
                return ok_json(Vec::<Value>::new());
            };
            let mut items = Vec::new();
            for _ in 0..max_items {
                match &mut entry.receiver {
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
            let qtype = args.get("qtype").and_then(Value::as_str).map(str::to_owned);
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
        "list_lan_peers" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let peers = rt.block_on(engine.list_lan_peers())?;
            ok_json(peers)
        }
        "wait_lan_peers_changed" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let timeout_ms = args
                .get("timeout_ms")
                .and_then(Value::as_u64)
                .unwrap_or(25_000);
            let (changed, peers) = rt.block_on(engine.wait_lan_peers_changed(timeout_ms))?;
            ok_json(serde_json::json!({
                "changed": changed,
                "peers": peers,
            }))
        }
        "reset_app_state" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let dash = rt.block_on(engine.reset_app_state())?;
            ok_json(dash)
        }
        "revoke_lan_peer" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let peer_dev_id = req_str(&args, "peer_dev_id")?;
            let peers = rt.block_on(engine.revoke_lan_peer(peer_dev_id))?;
            ok_json(peers)
        }
        "clear_revoked_lan_peers" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let peers = rt.block_on(engine.clear_revoked_lan_peers())?;
            ok_json(peers)
        }
        "send_config_to_lan_peer" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let peer_ip = req_str(&args, "peer_ip")?;
            let peer_port = args
                .get("peer_port")
                .and_then(Value::as_u64)
                .and_then(|v| u16::try_from(v).ok())
                .unwrap_or(15354);
            let peer_name = args
                .get("peer_name")
                .and_then(Value::as_str)
                .unwrap_or("LAN-Peer")
                .to_owned();
            let peer_id = args
                .get("peer_id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let res = rt
                .block_on(engine.send_config_to_lan_peer(peer_ip, peer_port, peer_name, peer_id))?;
            ok_json(res)
        }
        "sync_if_needed" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let res = rt.block_on(engine.sync_if_needed())?;
            ok_json(res)
        }
        "set_auto_sync_enabled" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let enabled = req_bool(&args, "enabled")?;
            let state = rt.block_on(engine.set_auto_sync_enabled(enabled))?;
            ok_json(state)
        }
        "set_open_in_background" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let enabled = req_bool(&args, "enabled")?;
            let state = rt.block_on(engine.set_open_in_background(enabled))?;
            ok_json(state)
        }
        "set_launch_at_startup" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let enabled = req_bool(&args, "enabled")?;
            let state = rt.block_on(engine.set_launch_at_startup(enabled))?;
            ok_json(state)
        }
        "set_android_notifications_enabled" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let enabled = req_bool(&args, "enabled")?;
            let state = rt.block_on(engine.set_android_notifications_enabled(enabled))?;
            ok_json(state)
        }
        "set_device_role" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let role = req_str(&args, "role")?;
            let state = rt.block_on(engine.set_device_role(role))?;
            ok_json(state)
        }
        "set_onboarding_completed" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let completed = req_bool(&args, "completed")?;
            let state = rt.block_on(engine.set_onboarding_completed(completed))?;
            ok_json(state)
        }
        "set_device_name" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let name = req_str(&args, "name")?;
            let state = rt.block_on(engine.set_device_name(name))?;
            ok_json(state)
        }
        "set_extended_safesearch_enabled" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let enabled = req_bool(&args, "enabled")?;
            let state = rt.block_on(engine.set_extended_safesearch_enabled(enabled))?;
            ok_json(state)
        }
        "setup_admin_account" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let pseudo = req_str(&args, "pseudo")?;
            let email = req_str(&args, "email")?;
            let password = req_str(&args, "password")?;
            let remember_unlock = req_bool(&args, "remember_unlock")?;
            let state =
                rt.block_on(engine.setup_admin_account(pseudo, email, password, remember_unlock))?;
            ok_json(state)
        }
        "unlock_admin" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let password = req_str(&args, "password")?;
            let state = rt.block_on(engine.unlock_admin(password))?;
            ok_json(state)
        }
        "lock_admin" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let state = rt.block_on(engine.lock_admin())?;
            ok_json(state)
        }
        "set_admin_remember_unlock" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let enabled = req_bool(&args, "enabled")?;
            let password = req_str(&args, "password")?;
            let state = rt.block_on(engine.set_admin_remember_unlock(enabled, password))?;
            ok_json(state)
        }
        "join_as_managed_user" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let admin_pubkey_hex = req_str(&args, "admin_pubkey_hex")?;
            let state = rt.block_on(engine.join_as_managed_user(admin_pubkey_hex))?;
            ok_json(state)
        }
        "create_admin_elevation_request" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let email = req_str(&args, "email")?;
            let password = req_str(&args, "password")?;
            let json = rt.block_on(engine.create_admin_elevation_request(email, password))?;
            ok_json(json)
        }
        "approve_admin_elevation_2fa" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let request_json = req_str(&args, "request_json")?;
            let password = req_str(&args, "password")?;
            let json = rt.block_on(engine.approve_admin_elevation_2fa(request_json, password))?;
            ok_json(json)
        }
        "complete_admin_elevation_2fa" => {
            let engine = get_engine(req_u64(&args, "engine_id")?)?;
            let approval_json = req_str(&args, "approval_json")?;
            let ephemeral_sk_hex = req_str(&args, "ephemeral_sk_hex")?;
            let email = req_str(&args, "email")?;
            let password = req_str(&args, "password")?;
            let code_2fa = req_str(&args, "code_2fa")?;
            let state = rt.block_on(engine.complete_admin_elevation_2fa(
                approval_json,
                ephemeral_sk_hex,
                email,
                password,
                code_2fa,
            ))?;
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
/// - The returned buffer must be freed with [`adsinkdns_ffi_free_buf`].
#[no_mangle]
pub unsafe extern "C" fn adsinkdns_ffi_json_call(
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
        // SAFETY: Caller guarantees `action_ptr` is non-null and valid for `action_len` bytes
        // for the duration of this FFI call.
        let action_bytes = unsafe { slice::from_raw_parts(action_ptr, action_len as usize) };
        let action = std::str::from_utf8(action_bytes)
            .map_err(|e| BridgeError::MalformedPayload(format!("Invalid UTF-8 action: {e}")))?;

        let args_val: Value = if args_ptr.is_null() || args_len == 0 {
            json!({})
        } else {
            // SAFETY: Caller guarantees `args_ptr` is non-null and valid for `args_len` bytes
            // for the duration of this FFI call.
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

    let bytes = serde_json::to_vec(&envelope)
        .unwrap_or_else(|_| b"{\"ok\":false,\"error_kind\":\"MalformedPayload\",\"error\":\"MalformedPayload: serialization failure\"}".to_vec());
    let boxed: Box<[u8]> = bytes.into_boxed_slice();
    let len = u32::try_from(boxed.len()).unwrap_or(u32::MAX);
    if !out_len.is_null() {
        // SAFETY: `out_len` was checked non-null and caller guarantees it is writable and aligned.
        unsafe {
            *out_len = len;
        }
    }
    Box::into_raw(boxed) as *mut u8
}

/// Frees a byte buffer returned by [`adsinkdns_ffi_json_call`].
///
/// # Safety
/// `ptr` and `len` must match a buffer previously allocated by [`adsinkdns_ffi_json_call`].
#[no_mangle]
pub unsafe extern "C" fn adsinkdns_ffi_free_buf(ptr: *mut u8, len: u32) {
    if !ptr.is_null() && len > 0 {
        let len_usize = len as usize;
        // SAFETY: Caller guarantees `(ptr, len)` was returned by `adsinkdns_ffi_json_call`
        // via `Box::into_raw(bytes.into_boxed_slice())` and has not been freed yet.
        unsafe {
            let _ = Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len_usize));
        }
    }
}

#[cfg(test)]
#[path = "ffi_c_api_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "ffi_c_api_sync_tests.rs"]
mod sync_tests;
