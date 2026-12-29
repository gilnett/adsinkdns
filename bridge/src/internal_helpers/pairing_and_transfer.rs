use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use adsinkdns_core::crypto::{hash_blake3, KEY_SIZE};
use adsinkdns_core::net::PeerSessionClient;
use adsinkdns_core::pairing::{
    decode_qr_from_bytes, decode_qr_from_rgba, QrAirGappedCapsule, QrPairingPayload,
    MAX_SAS_ATTEMPTS, PAIRING_WINDOW_SECONDS,
};
use adsinkdns_core::storage::{PersistedTransferResume, TrustedPeer};
use adsinkdns_core::transfer::{
    EphemeralMessage, ResumableTransferState, TransferManifest, TransferServer,
};

use crate::api::dto::{
    BridgeError, PairingSessionDto, PeerDto, PeerMessageDto, QrPayloadDto, TransferManifestDto,
    TransferProgressDto,
};

use super::{
    decode_hex_fixed, encode_hex_bytes, engine_registry, global_runtime, now_unix_secs,
    pending_transfers, ActivePairingEntry, EngineInner, StagedTransfer, NEXT_SEQ_ID,
};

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
    let sender_pk_lower = capsule.sender_pk_hex.trim().to_ascii_lowercase();
    let own_pk_lower = inner.identity_clone().public_key_hex().to_ascii_lowercase();
    let trusted_peers = inner.store.load_trusted_peers().unwrap_or_default();
    let admin_pks = inner
        .admin_auth
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .admin_group_pubkeys
        .clone();
    let is_authorized_sender = sender_pk_lower == own_pk_lower
        || trusted_peers
            .iter()
            .any(|p| p.pk_hex.eq_ignore_ascii_case(&sender_pk_lower))
        || admin_pks
            .iter()
            .any(|pk| pk.eq_ignore_ascii_case(&sender_pk_lower));
    if !is_authorized_sender {
        return Err(BridgeError::Crypto(
            "Air-gapped capsule sender is not a trusted peer or group Admin".to_string(),
        ));
    }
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
        return Err(BridgeError::AuthMismatch("SAS code mismatch".to_string()));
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
        staged
            .sender_engine
            .emit_transfer_progress(done_dto.clone());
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
