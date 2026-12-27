use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::{Buf, BufMut, BytesMut};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, ToSocketAddrs};
use tokio::sync::{mpsc, Mutex as AsyncMutex};
use tracing::{debug, warn};

use crate::crypto::{
    encode_hex, hash_blake3, DirectionalSessionKeys, IdentityKeyPair, SymmetricCipher, NONCE_SIZE,
};
use crate::error::{Error, Result};
use crate::net::session::{PeerSessionClient, PeerSessionListener};
use crate::storage::{LocalStore, PersistedTransferResume};
use crate::transfer::chunker::{ResumableTransferState, TransferManifest, CHUNK_SIZE};

const MAX_TRANSFER_FRAME_LEN: usize = 2 * 1024 * 1024;
const AEAD_TAG_LEN: usize = 16;
const MIN_TRANSFER_FRAME_LEN: usize = NONCE_SIZE + 1 + AEAD_TAG_LEN;
const MAX_EPHEMERAL_BODY_LEN: usize = 65_536;
const DEFAULT_EPHEMERAL_TTL_SECS: u64 = 300;
const MAX_CHUNK_RETRIES: usize = 3;
const TRANSFER_FRAME_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

const MSG_TRANSFER_INIT: u8 = 1;
const MSG_RESUME_BITMAP: u8 = 2;
const MSG_CHUNK_DATA: u8 = 3;
const MSG_CHUNK_ACK: u8 = 4;
const MSG_TRANSFER_COMPLETE: u8 = 5;
const MSG_EPHEMERAL_PUSH: u8 = 6;
const MSG_EPHEMERAL_ACK: u8 = 7;
const MSG_PROTOCOL_ERROR: u8 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EphemeralMessageKind {
    Text,
    Clipboard,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EphemeralMessage {
    pub id: String,
    pub kind: EphemeralMessageKind,
    pub body: String,
    pub ttl_secs: u64,
    pub created_at_unix: u64,
}

impl EphemeralMessage {
    pub fn text(body: impl Into<String>) -> Self {
        Self::new(EphemeralMessageKind::Text, body)
    }

    pub fn clipboard(body: impl Into<String>) -> Self {
        Self::new(EphemeralMessageKind::Clipboard, body)
    }

    fn new(kind: EphemeralMessageKind, body: impl Into<String>) -> Self {
        let mut id_bytes = [0u8; 16];
        OsRng.fill_bytes(&mut id_bytes);
        Self {
            id: encode_hex(&id_bytes),
            kind,
            body: body.into(),
            ttl_secs: DEFAULT_EPHEMERAL_TTL_SECS,
            created_at_unix: current_unix_secs(),
        }
    }

    pub fn with_ttl(mut self, ttl_secs: u64) -> Self {
        self.ttl_secs = ttl_secs;
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.body.is_empty() {
            return Err(Error::MalformedPayload(
                "Ephemeral message body cannot be empty".into(),
            ));
        }
        if self.body.len() > MAX_EPHEMERAL_BODY_LEN {
            return Err(Error::MalformedPayload(format!(
                "Ephemeral message body exceeds {MAX_EPHEMERAL_BODY_LEN} bytes"
            )));
        }
        if self.ttl_secs == 0 {
            return Err(Error::MalformedPayload(
                "Ephemeral message TTL must be positive".into(),
            ));
        }
        Ok(())
    }

    pub fn is_expired(&self, now_unix: u64) -> bool {
        now_unix > self.created_at_unix.saturating_add(self.ttl_secs)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferProgressEvent {
    pub transfer_id: String,
    pub file_name: String,
    pub total_bytes: u64,
    pub transferred_bytes: u64,
    pub chunk_statuses: Vec<u8>,
    pub blake3_verified: bool,
    pub paused: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TransferInitPayload {
    transfer_id: String,
    manifest: TransferManifest,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ResumeBitmapPayload {
    transfer_id: String,
    missing_chunks: Vec<u32>,
    received_mask: Vec<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ChunkAckPayload {
    index: u32,
    ok: bool,
    reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TransferCompletePayload {
    transfer_id: String,
    blake3_verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProtocolErrorPayload {
    kind: String,
    message: String,
}

enum DecodedFrame {
    TransferInit(TransferInitPayload),
    ResumeBitmap(ResumeBitmapPayload),
    ChunkData { index: u32, data: Vec<u8> },
    ChunkAck(ChunkAckPayload),
    TransferComplete(TransferCompletePayload),
    EphemeralPush(EphemeralMessage),
    EphemeralAck,
    ProtocolError(ProtocolErrorPayload),
}

struct EncryptedChannel {
    stream: TcpStream,
    send_cipher: SymmetricCipher,
    recv_cipher: SymmetricCipher,
}

impl EncryptedChannel {
    fn from_session_parts(stream: TcpStream, keys: &DirectionalSessionKeys) -> Self {
        Self {
            stream,
            send_cipher: SymmetricCipher::new(&keys.send_key),
            recv_cipher: SymmetricCipher::new(&keys.recv_key),
        }
    }

    async fn send_raw_frame(&mut self, msg_type: u8, payload: &[u8]) -> Result<()> {
        let mut plaintext = Vec::with_capacity(1 + payload.len());
        plaintext.push(msg_type);
        plaintext.extend_from_slice(payload);

        let nonce = SymmetricCipher::generate_nonce();
        let ciphertext = self.send_cipher.encrypt(&nonce, &plaintext)?;
        let frame_len = NONCE_SIZE + ciphertext.len();
        if frame_len > MAX_TRANSFER_FRAME_LEN {
            return Err(Error::MalformedPayload(format!(
                "Outgoing frame length {frame_len} exceeds limit {MAX_TRANSFER_FRAME_LEN}"
            )));
        }

        let mut frame = BytesMut::with_capacity(4 + frame_len);
        frame.put_u32(frame_len as u32);
        frame.put_slice(&nonce);
        frame.put_slice(&ciphertext);
        self.stream.write_all(&frame).await?;
        self.stream.flush().await?;
        Ok(())
    }

    async fn send_json<T: Serialize>(&mut self, msg_type: u8, value: &T) -> Result<()> {
        let json = serde_json::to_vec(value)?;
        self.send_raw_frame(msg_type, &json).await
    }

    async fn send_chunk(&mut self, index: u32, data: &[u8]) -> Result<()> {
        let mut buf = BytesMut::with_capacity(4 + data.len());
        buf.put_u32(index);
        buf.put_slice(data);
        self.send_raw_frame(MSG_CHUNK_DATA, &buf).await
    }

    async fn send_chunk_corrupted_wire(&mut self, index: u32, data: &[u8]) -> Result<()> {
        let mut payload = BytesMut::with_capacity(4 + data.len());
        payload.put_u32(index);
        payload.put_slice(data);

        let mut plaintext = Vec::with_capacity(1 + payload.len());
        plaintext.push(MSG_CHUNK_DATA);
        plaintext.extend_from_slice(&payload);

        let nonce = SymmetricCipher::generate_nonce();
        let mut ciphertext = self.send_cipher.encrypt(&nonce, &plaintext)?;
        if let Some(first) = ciphertext.first_mut() {
            *first ^= 0x01;
        }
        let frame_len = NONCE_SIZE + ciphertext.len();

        let mut frame = BytesMut::with_capacity(4 + frame_len);
        frame.put_u32(frame_len as u32);
        frame.put_slice(&nonce);
        frame.put_slice(&ciphertext);
        self.stream.write_all(&frame).await?;
        self.stream.flush().await?;
        Ok(())
    }

    async fn recv_frame(&mut self) -> Result<DecodedFrame> {
        let mut len_buf = [0u8; 4];
        self.stream.read_exact(&mut len_buf).await?;
        let frame_len = u32::from_be_bytes(len_buf) as usize;
        if !(MIN_TRANSFER_FRAME_LEN..=MAX_TRANSFER_FRAME_LEN).contains(&frame_len) {
            return Err(Error::MalformedPayload(format!(
                "Invalid transfer frame length: {frame_len}"
            )));
        }

        let mut frame_buf = BytesMut::zeroed(frame_len);
        self.stream.read_exact(&mut frame_buf).await?;

        let mut nonce = [0u8; NONCE_SIZE];
        frame_buf.copy_to_slice(&mut nonce);
        let ciphertext = frame_buf.as_ref();

        let plaintext = self.recv_cipher.decrypt(&nonce, ciphertext)?;
        let Some((&msg_type, body)) = plaintext.split_first() else {
            return Err(Error::MalformedPayload("Empty decrypted frame".into()));
        };

        match msg_type {
            MSG_TRANSFER_INIT => Ok(DecodedFrame::TransferInit(serde_json::from_slice(body)?)),
            MSG_RESUME_BITMAP => Ok(DecodedFrame::ResumeBitmap(serde_json::from_slice(body)?)),
            MSG_CHUNK_DATA => {
                if body.len() < 4 {
                    return Err(Error::MalformedPayload("Truncated chunk frame".into()));
                }
                let index = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                Ok(DecodedFrame::ChunkData {
                    index,
                    data: body[4..].to_vec(),
                })
            }
            MSG_CHUNK_ACK => Ok(DecodedFrame::ChunkAck(serde_json::from_slice(body)?)),
            MSG_TRANSFER_COMPLETE => Ok(DecodedFrame::TransferComplete(serde_json::from_slice(
                body,
            )?)),
            MSG_EPHEMERAL_PUSH => Ok(DecodedFrame::EphemeralPush(serde_json::from_slice(body)?)),
            MSG_EPHEMERAL_ACK => Ok(DecodedFrame::EphemeralAck),
            MSG_PROTOCOL_ERROR => Ok(DecodedFrame::ProtocolError(serde_json::from_slice(body)?)),
            other => Err(Error::MalformedPayload(format!(
                "Unknown transfer message type: {other}"
            ))),
        }
    }

    async fn recv_frame_with_timeout(&mut self, timeout: Duration) -> Result<DecodedFrame> {
        match tokio::time::timeout(timeout, self.recv_frame()).await {
            Ok(res) => res,
            Err(_) => Err(Error::Network(format!(
                "Transfer frame idle timeout after {}s",
                timeout.as_secs()
            ))),
        }
    }

    async fn send_protocol_error(&mut self, kind: &str, message: &str) {
        let payload = ProtocolErrorPayload {
            kind: kind.to_string(),
            message: message.to_string(),
        };
        let _ = self.send_json(MSG_PROTOCOL_ERROR, &payload).await;
    }
}

pub struct TransferServer {
    listener: PeerSessionListener,
    save_dir: PathBuf,
    store: LocalStore,
    progress_tx: mpsc::Sender<TransferProgressEvent>,
}

impl TransferServer {
    pub async fn bind(
        addr: impl ToSocketAddrs,
        identity: IdentityKeyPair,
        save_dir: PathBuf,
        store: LocalStore,
        progress_tx: mpsc::Sender<TransferProgressEvent>,
    ) -> Result<Self> {
        fs::create_dir_all(&save_dir)?;
        let listener = PeerSessionListener::bind(addr, identity).await?;
        Ok(Self {
            listener,
            save_dir,
            store,
            progress_tx,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.listener.local_addr()
    }

    pub fn sanitize_incoming_filename(name: &str) -> String {
        let normalized = name.replace('\\', "/");
        let leaf = normalized
            .rsplit('/')
            .next()
            .unwrap_or("")
            .trim()
            .trim_matches('\0');
        let mapped: String = leaf
            .chars()
            .map(|c| match c {
                '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' | '\0' => '_',
                _ if c.is_control() => '_',
                _ => c,
            })
            .collect();
        let cleaned = mapped.trim_end_matches(['.', ' ']).to_string();
        if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
            return "transfer.bin".to_string();
        }
        let stem = cleaned.split('.').next().unwrap_or("");
        if is_windows_reserved_device_stem(stem) {
            format!("_{cleaned}")
        } else {
            cleaned
        }
    }

    pub async fn serve_once(&self) -> Result<()> {
        self.serve_once_with_idle_timeout(TRANSFER_FRAME_IDLE_TIMEOUT)
            .await
    }

    fn verify_trusted_peer(&self, peer_pk: &[u8; 32]) -> Result<()> {
        let pk_hex = encode_hex(peer_pk);
        if self.store.find_trusted_peer_by_pk(&pk_hex)?.is_none() {
            return Err(Error::Crypto(
                "Untrusted peer identity rejected by TransferServer".into(),
            ));
        }
        Ok(())
    }

    async fn serve_once_with_idle_timeout(&self, idle_timeout: Duration) -> Result<()> {
        let session = self.listener.accept().await?;
        let (stream, keys, peer_pk, _sas, _nonce) = session.split_parts();
        self.verify_trusted_peer(&peer_pk)?;
        let mut channel = EncryptedChannel::from_session_parts(stream, &keys);
        match self.handle_file_session(&mut channel, idle_timeout).await? {
            SessionOutcome::Completed => Ok(()),
            SessionOutcome::ClientDisconnected => Err(Error::Io(std::io::Error::new(
                ErrorKind::UnexpectedEof,
                "Transfer client disconnected before completion",
            ))),
        }
    }

    pub async fn serve_with_resume(&self) -> Result<()> {
        loop {
            let session = self.listener.accept().await?;
            let (stream, keys, peer_pk, _sas, _nonce) = session.split_parts();
            self.verify_trusted_peer(&peer_pk)?;
            let mut channel = EncryptedChannel::from_session_parts(stream, &keys);
            match self
                .handle_file_session(&mut channel, TRANSFER_FRAME_IDLE_TIMEOUT)
                .await
            {
                Ok(SessionOutcome::Completed) => return Ok(()),
                Ok(SessionOutcome::ClientDisconnected) => {
                    debug!("Transfer client disconnected mid-transfer; awaiting resume reconnect");
                    continue;
                }
                Err(err) => return Err(err),
            }
        }
    }

    pub async fn recv_ephemeral_message(&self) -> Result<EphemeralMessage> {
        self.recv_ephemeral_message_with_idle_timeout(TRANSFER_FRAME_IDLE_TIMEOUT)
            .await
    }

    async fn recv_ephemeral_message_with_idle_timeout(
        &self,
        idle_timeout: Duration,
    ) -> Result<EphemeralMessage> {
        let session = self.listener.accept().await?;
        let (stream, keys, peer_pk, _sas, _nonce) = session.split_parts();
        self.verify_trusted_peer(&peer_pk)?;
        let mut channel = EncryptedChannel::from_session_parts(stream, &keys);

        let frame = channel.recv_frame_with_timeout(idle_timeout).await?;
        match frame {
            DecodedFrame::EphemeralPush(msg) => {
                if let Err(err) = msg.validate() {
                    channel
                        .send_protocol_error("malformed", &err.to_string())
                        .await;
                    return Err(err);
                }
                if msg.is_expired(current_unix_secs()) {
                    let err = Error::TokenExpired("Received expired ephemeral message".into());
                    channel
                        .send_protocol_error("expired", &err.to_string())
                        .await;
                    return Err(err);
                }
                channel.send_raw_frame(MSG_EPHEMERAL_ACK, &[]).await?;
                Ok(msg)
            }
            _ => {
                let err = Error::MalformedPayload(
                    "Expected EphemeralPush frame on ephemeral receiver".into(),
                );
                channel
                    .send_protocol_error("malformed", &err.to_string())
                    .await;
                Err(err)
            }
        }
    }

    async fn handle_file_session(
        &self,
        channel: &mut EncryptedChannel,
        idle_timeout: Duration,
    ) -> Result<SessionOutcome> {
        let init = match channel.recv_frame_with_timeout(idle_timeout).await {
            Ok(DecodedFrame::TransferInit(init)) => init,
            Ok(_) => {
                let err = Error::MalformedPayload("Expected TransferInit frame".into());
                channel
                    .send_protocol_error("malformed", &err.to_string())
                    .await;
                return Err(err);
            }
            Err(Error::Io(io_err)) if is_disconnect_error(&io_err) => {
                return Ok(SessionOutcome::ClientDisconnected);
            }
            Err(err) => return Err(err),
        };

        validate_manifest(&init.manifest)?;
        let sanitized_name = Self::sanitize_incoming_filename(&init.manifest.file_name);
        let transfer_id = compute_transfer_id(&sanitized_name, &init.manifest.root_hash);

        let part_path = self.part_file_path(&transfer_id);
        let final_path = self.save_dir.join(&sanitized_name);

        let mut state = match self.store.load_transfer_state(&transfer_id)? {
            Some(persisted)
                if persisted.total_chunks == init.manifest.chunk_count
                    && persisted.total_size == init.manifest.total_size
                    && part_path.exists() =>
            {
                persisted.to_resumable_state()
            }
            _ => ResumableTransferState::new(init.manifest.chunk_count),
        };

        ensure_part_file_allocated(&part_path, init.manifest.total_size)?;

        let mut chunk_statuses: Vec<u8> = (0..init.manifest.chunk_count)
            .map(|idx| u8::from(state.is_chunk_received(idx)))
            .collect();

        let received_mask: Vec<bool> = (0..init.manifest.chunk_count)
            .map(|idx| state.is_chunk_received(idx))
            .collect();

        let bitmap_payload = ResumeBitmapPayload {
            transfer_id: transfer_id.clone(),
            missing_chunks: state.missing_chunks(),
            received_mask,
        };
        channel
            .send_json(MSG_RESUME_BITMAP, &bitmap_payload)
            .await?;

        while !state.is_complete() {
            let frame = match channel.recv_frame_with_timeout(idle_timeout).await {
                Ok(frame) => frame,
                Err(Error::Io(io_err)) if is_disconnect_error(&io_err) => {
                    return Ok(SessionOutcome::ClientDisconnected);
                }
                Err(Error::Crypto(msg)) => {
                    channel.send_protocol_error("crypto", &msg).await;
                    return Err(Error::Crypto(msg));
                }
                Err(err) => {
                    channel
                        .send_protocol_error("malformed", &err.to_string())
                        .await;
                    return Err(err);
                }
            };

            match frame {
                DecodedFrame::ChunkData { index, data } => {
                    let Some(meta) = init.manifest.chunks.get(index as usize) else {
                        let ack = ChunkAckPayload {
                            index,
                            ok: false,
                            reason: Some("Chunk index out of bounds".into()),
                        };
                        channel.send_json(MSG_CHUNK_ACK, &ack).await?;
                        continue;
                    };

                    let chunk_hash = hash_blake3(&data);
                    if data.len() != meta.size || chunk_hash != meta.blake3_hash {
                        if let Some(slot) = chunk_statuses.get_mut(index as usize) {
                            *slot = 2;
                        }
                        self.emit_progress(
                            &transfer_id,
                            &sanitized_name,
                            &init.manifest,
                            &chunk_statuses,
                            false,
                        )
                        .await;
                        let ack = ChunkAckPayload {
                            index,
                            ok: false,
                            reason: Some("BLAKE3 chunk verification failed".into()),
                        };
                        channel.send_json(MSG_CHUNK_ACK, &ack).await?;
                        continue;
                    }

                    write_chunk_to_part(&part_path, meta.offset, &data)?;
                    state.mark_received(index);
                    if let Some(slot) = chunk_statuses.get_mut(index as usize) {
                        *slot = 1;
                    }

                    let persisted = PersistedTransferResume::from_resumable_state(
                        transfer_id.clone(),
                        sanitized_name.clone(),
                        init.manifest.total_size,
                        init.manifest.chunk_size as u32,
                        encode_hex(&init.manifest.root_hash),
                        final_path.to_string_lossy().into_owned(),
                        current_unix_secs(),
                        &state,
                    );
                    self.store.save_transfer_state(&persisted)?;

                    self.emit_progress(
                        &transfer_id,
                        &sanitized_name,
                        &init.manifest,
                        &chunk_statuses,
                        false,
                    )
                    .await;

                    let ack = ChunkAckPayload {
                        index,
                        ok: true,
                        reason: None,
                    };
                    channel.send_json(MSG_CHUNK_ACK, &ack).await?;
                }
                _ => {
                    let err = Error::MalformedPayload(
                        "Unexpected frame during active chunk transfer".into(),
                    );
                    channel
                        .send_protocol_error("malformed", &err.to_string())
                        .await;
                    return Err(err);
                }
            }
        }

        // Verify full file chunk hashes & root hash before finalizing
        if !verify_part_file_root_hash(&part_path, &init.manifest)? {
            let err = Error::Crypto("Final BLAKE3 root_hash verification failed".into());
            channel
                .send_protocol_error("crypto", &err.to_string())
                .await;
            return Err(err);
        }

        if final_path.exists() {
            fs::remove_file(&final_path)?;
        }
        fs::rename(&part_path, &final_path)?;
        let _ = self.store.delete_transfer_state(&transfer_id);

        self.emit_progress(
            &transfer_id,
            &sanitized_name,
            &init.manifest,
            &chunk_statuses,
            true,
        )
        .await;

        let complete = TransferCompletePayload {
            transfer_id,
            blake3_verified: true,
        };
        channel.send_json(MSG_TRANSFER_COMPLETE, &complete).await?;
        Ok(SessionOutcome::Completed)
    }

    fn part_file_path(&self, transfer_id: &str) -> PathBuf {
        let id_hash = encode_hex(&hash_blake3(transfer_id.as_bytes()));
        self.save_dir.join(format!(".part.{id_hash}.tmp"))
    }

    async fn emit_progress(
        &self,
        transfer_id: &str,
        file_name: &str,
        manifest: &TransferManifest,
        chunk_statuses: &[u8],
        blake3_verified: bool,
    ) {
        let transferred_bytes: u64 = manifest
            .chunks
            .iter()
            .zip(chunk_statuses.iter())
            .filter_map(|(meta, &status)| {
                if status == 1 {
                    Some(meta.size as u64)
                } else {
                    None
                }
            })
            .sum();

        let event = TransferProgressEvent {
            transfer_id: transfer_id.to_string(),
            file_name: file_name.to_string(),
            total_bytes: manifest.total_size,
            transferred_bytes,
            chunk_statuses: chunk_statuses.to_vec(),
            blake3_verified,
            paused: false,
        };
        if self.progress_tx.try_send(event).is_err() {
            warn!("Progress channel full/closed; dropped progress update");
        }
    }
}

enum SessionOutcome {
    Completed,
    ClientDisconnected,
}

pub struct TransferClient {
    channel: AsyncMutex<EncryptedChannel>,
}

impl TransferClient {
    pub async fn connect(
        addr: impl ToSocketAddrs,
        identity: IdentityKeyPair,
        expected_peer_pk: Option<[u8; 32]>,
    ) -> Result<Self> {
        let session = PeerSessionClient::connect(addr, identity, expected_peer_pk).await?;
        let (stream, keys, _peer_pk, _sas, _nonce) = session.split_parts();
        Ok(Self {
            channel: AsyncMutex::new(EncryptedChannel::from_session_parts(stream, &keys)),
        })
    }

    pub async fn send_file(&self, path: impl AsRef<Path>) -> Result<()> {
        self.send_or_resume_internal(path.as_ref(), None, None)
            .await
            .map(|_| ())
    }

    pub async fn send_chunks_up_to(&self, path: impl AsRef<Path>, max_chunks: u32) -> Result<u32> {
        self.send_or_resume_internal(path.as_ref(), Some(max_chunks), None)
            .await
    }

    pub async fn resume_file(&self, path: impl AsRef<Path>) -> Result<u32> {
        self.send_or_resume_internal(path.as_ref(), None, None)
            .await
    }

    pub async fn send_file_with_corrupted_chunk(
        &self,
        path: impl AsRef<Path>,
        corrupt_chunk_index: u32,
    ) -> Result<()> {
        self.send_or_resume_internal(path.as_ref(), None, Some(corrupt_chunk_index))
            .await
            .map(|_| ())
    }

    pub async fn send_ephemeral_message(&self, msg: EphemeralMessage) -> Result<()> {
        msg.validate()?;
        let mut channel = self.channel.lock().await;
        channel.send_json(MSG_EPHEMERAL_PUSH, &msg).await?;
        match channel.recv_frame().await? {
            DecodedFrame::EphemeralAck => Ok(()),
            DecodedFrame::ProtocolError(err) => Err(map_protocol_error(err)),
            _ => Err(Error::MalformedPayload(
                "Expected EphemeralAck from peer".into(),
            )),
        }
    }

    async fn send_or_resume_internal(
        &self,
        path: &Path,
        max_chunks: Option<u32>,
        corrupt_chunk_index: Option<u32>,
    ) -> Result<u32> {
        let manifest = TransferManifest::build_from_path(path)?;
        if let Some(bad_idx) = corrupt_chunk_index {
            if bad_idx >= manifest.chunk_count {
                return Err(Error::MalformedPayload(format!(
                    "Corrupt chunk index {bad_idx} out of bounds ({})",
                    manifest.chunk_count
                )));
            }
        }

        let sanitized_name = TransferServer::sanitize_incoming_filename(&manifest.file_name);
        let transfer_id = compute_transfer_id(&sanitized_name, &manifest.root_hash);

        let mut channel = self.channel.lock().await;
        let init = TransferInitPayload {
            transfer_id,
            manifest: manifest.clone(),
        };
        channel.send_json(MSG_TRANSFER_INIT, &init).await?;

        let bitmap = match channel.recv_frame().await? {
            DecodedFrame::ResumeBitmap(b) => b,
            DecodedFrame::ProtocolError(err) => return Err(map_protocol_error(err)),
            _ => {
                return Err(Error::MalformedPayload(
                    "Expected ResumeBitmap from transfer server".into(),
                ));
            }
        };

        let mut file = File::open(path)?;
        let mut sent_count = 0u32;

        for idx in bitmap.missing_chunks {
            if let Some(limit) = max_chunks {
                if sent_count >= limit {
                    return Ok(sent_count);
                }
            }

            let meta = manifest.chunks.get(idx as usize).ok_or_else(|| {
                Error::MalformedPayload(format!("Server requested invalid chunk index {idx}"))
            })?;
            let mut buf = vec![0u8; meta.size];
            file.seek(SeekFrom::Start(meta.offset))?;
            file.read_exact(&mut buf)?;

            if corrupt_chunk_index == Some(idx) {
                channel.send_chunk_corrupted_wire(idx, &buf).await?;
                match channel.recv_frame().await {
                    Ok(DecodedFrame::ProtocolError(err)) => return Err(map_protocol_error(err)),
                    Ok(_) => {
                        return Err(Error::Crypto(
                            "Server failed to reject AEAD-corrupted chunk".into(),
                        ));
                    }
                    Err(err) => return Err(err),
                }
            }

            let mut acked = false;
            for _attempt in 0..MAX_CHUNK_RETRIES {
                channel.send_chunk(idx, &buf).await?;
                match channel.recv_frame().await? {
                    DecodedFrame::ChunkAck(ack) if ack.index == idx && ack.ok => {
                        acked = true;
                        break;
                    }
                    DecodedFrame::ChunkAck(ack) if ack.index == idx => {
                        warn!(
                            chunk = idx,
                            reason = ?ack.reason,
                            "Chunk rejected by receiver; retrying"
                        );
                        continue;
                    }
                    DecodedFrame::ProtocolError(err) => return Err(map_protocol_error(err)),
                    _ => {
                        return Err(Error::MalformedPayload(
                            "Unexpected frame while awaiting ChunkAck".into(),
                        ));
                    }
                }
            }

            if !acked {
                return Err(Error::Crypto(format!(
                    "Chunk {idx} failed integrity verification after {MAX_CHUNK_RETRIES} retries"
                )));
            }

            sent_count += 1;
        }

        if let Some(limit) = max_chunks {
            if sent_count >= limit && sent_count < manifest.chunk_count {
                return Ok(sent_count);
            }
        }

        match channel.recv_frame().await? {
            DecodedFrame::TransferComplete(done) if done.blake3_verified => Ok(sent_count),
            DecodedFrame::TransferComplete(_) => Err(Error::Crypto(
                "Transfer completed without BLAKE3 verification".into(),
            )),
            DecodedFrame::ProtocolError(err) => Err(map_protocol_error(err)),
            _ => Err(Error::MalformedPayload(
                "Expected TransferComplete frame from server".into(),
            )),
        }
    }
}

fn validate_manifest(manifest: &TransferManifest) -> Result<()> {
    if manifest.chunk_size != CHUNK_SIZE {
        return Err(Error::MalformedPayload(format!(
            "Unsupported chunk size: {}",
            manifest.chunk_size
        )));
    }
    if manifest.chunks.len() != manifest.chunk_count as usize {
        return Err(Error::MalformedPayload(
            "Manifest chunk_count mismatch".into(),
        ));
    }
    let mut expected_offset = 0u64;
    for (idx, chunk) in manifest.chunks.iter().enumerate() {
        if chunk.index != idx as u32 || chunk.offset != expected_offset || chunk.size > CHUNK_SIZE {
            return Err(Error::MalformedPayload(
                "Invalid chunk offset or size in manifest".into(),
            ));
        }
        expected_offset = expected_offset.saturating_add(chunk.size as u64);
    }
    if expected_offset != manifest.total_size {
        return Err(Error::MalformedPayload(
            "Manifest total_size does not match sum of chunks".into(),
        ));
    }
    Ok(())
}

fn compute_transfer_id(sanitized_name: &str, root_hash: &[u8; 32]) -> String {
    format!("{}:{}", sanitized_name, encode_hex(root_hash))
}

fn ensure_part_file_allocated(part_path: &Path, total_size: u64) -> Result<()> {
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(part_path)?;
    if file.metadata()?.len() != total_size {
        file.set_len(total_size)?;
    }
    Ok(())
}

fn write_chunk_to_part(part_path: &Path, offset: u64, data: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new().write(true).open(part_path)?;
    file.seek(SeekFrom::Start(offset))?;
    file.write_all(data)?;
    file.sync_data()?;
    Ok(())
}

fn verify_part_file_root_hash(part_path: &Path, manifest: &TransferManifest) -> Result<bool> {
    let mut file = File::open(part_path)?;
    let mut root_hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; CHUNK_SIZE];

    for chunk in &manifest.chunks {
        file.seek(SeekFrom::Start(chunk.offset))?;
        let slice = &mut buf[..chunk.size];
        file.read_exact(slice)?;
        let actual_hash = hash_blake3(slice);
        if actual_hash != chunk.blake3_hash {
            return Ok(false);
        }
        root_hasher.update(&actual_hash);
    }

    let computed_root = *root_hasher.finalize().as_bytes();
    Ok(computed_root == manifest.root_hash)
}

fn map_protocol_error(err: ProtocolErrorPayload) -> Error {
    match err.kind.as_str() {
        "crypto" => Error::Crypto(err.message),
        "expired" => Error::TokenExpired(err.message),
        "auth" => Error::AuthMismatch {
            expected: "valid peer".into(),
            actual: err.message,
        },
        _ => Error::MalformedPayload(err.message),
    }
}

fn is_windows_reserved_device_stem(stem: &str) -> bool {
    matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn is_disconnect_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        ErrorKind::UnexpectedEof
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::BrokenPipe
    )
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sanitize_filename_and_ephemeral_validation() {
        assert_eq!(
            TransferServer::sanitize_incoming_filename("../../etc/passwd"),
            "passwd"
        );
        assert_eq!(
            TransferServer::sanitize_incoming_filename("..\\..\\evil.txt"),
            "evil.txt"
        );
        assert_eq!(
            TransferServer::sanitize_incoming_filename(".."),
            "transfer.bin"
        );
        assert_eq!(TransferServer::sanitize_incoming_filename("CON"), "_CON");
        assert_eq!(
            TransferServer::sanitize_incoming_filename("con.txt"),
            "_con.txt"
        );
        assert_eq!(
            TransferServer::sanitize_incoming_filename("LPT9.log.  "),
            "_LPT9.log"
        );
        assert_eq!(TransferServer::sanitize_incoming_filename("com1"), "_com1");
        assert_eq!(
            TransferServer::sanitize_incoming_filename("normal.txt... "),
            "normal.txt"
        );
        assert_eq!(
            TransferServer::sanitize_incoming_filename("... "),
            "transfer.bin"
        );

        assert!(matches!(
            EphemeralMessage::text("").validate(),
            Err(Error::MalformedPayload(_))
        ));
        let msg = EphemeralMessage::clipboard("secret").with_ttl(10);
        assert!(msg.validate().is_ok());
        assert!(!msg.is_expired(msg.created_at_unix + 10));
        assert!(msg.is_expired(msg.created_at_unix + 11));
    }

    #[tokio::test]
    async fn test_zero_byte_file_transfer_roundtrip() {
        let dir_src = tempfile::tempdir().expect("src");
        let dir_dst = tempfile::tempdir().expect("dst");
        let store_dst = LocalStore::open(dir_dst.path()).expect("store");
        let empty_src = dir_src.path().join("empty.txt");
        fs::write(&empty_src, b"").expect("write empty");

        let id_srv = IdentityKeyPair::generate();
        let id_cli = IdentityKeyPair::generate();
        store_dst
            .upsert_trusted_peer(crate::storage::TrustedPeer {
                dev_id: "test-cli-0byte".into(),
                dev_name: "Test-Cli".into(),
                pk_hex: encode_hex(&id_cli.public_key_bytes()),
                paired_at_unix: 1_765_000_000,
                last_ip: "127.0.0.1".into(),
                last_port: 15354,
            })
            .expect("register trusted peer");
        let (tx, mut rx) = mpsc::channel(8);

        let srv = TransferServer::bind(
            "127.0.0.1:0",
            id_srv.clone(),
            dir_dst.path().to_path_buf(),
            store_dst,
            tx,
        )
        .await
        .expect("bind");
        let addr = srv.local_addr();
        let handle = tokio::spawn(async move { srv.serve_once().await });

        let cli = TransferClient::connect(addr, id_cli, Some(id_srv.public_key_bytes()))
            .await
            .expect("connect");
        cli.send_file(&empty_src).await.expect("send 0-byte");
        handle.await.expect("join").expect("serve");

        assert_eq!(
            fs::read(dir_dst.path().join("empty.txt")).expect("read"),
            b""
        );
        let ev = rx.try_recv().expect("progress event");
        assert!(ev.blake3_verified);
        assert_eq!(ev.total_bytes, 0);
    }

    #[tokio::test]
    async fn test_transfer_server_post_handshake_idle_timeout_returns_network_error() {
        let dir_dst = tempfile::tempdir().expect("dst");
        let store_dst = LocalStore::open(dir_dst.path()).expect("store");
        let id_srv = IdentityKeyPair::generate();
        let id_cli = IdentityKeyPair::generate();
        store_dst
            .upsert_trusted_peer(crate::storage::TrustedPeer {
                dev_id: "test-cli-timeout".into(),
                dev_name: "Test-Cli".into(),
                pk_hex: encode_hex(&id_cli.public_key_bytes()),
                paired_at_unix: 1_765_000_000,
                last_ip: "127.0.0.1".into(),
                last_port: 15354,
            })
            .expect("register trusted peer");
        let (tx, _rx) = mpsc::channel(8);

        let srv = TransferServer::bind(
            "127.0.0.1:0",
            id_srv.clone(),
            dir_dst.path().to_path_buf(),
            store_dst,
            tx,
        )
        .await
        .expect("bind");
        let addr = srv.local_addr();
        let srv_handle = tokio::spawn(async move {
            srv.serve_once_with_idle_timeout(Duration::from_millis(80))
                .await
        });

        // Complete handshake, then hold connection open without sending TransferInit
        let _cli = TransferClient::connect(addr, id_cli, Some(id_srv.public_key_bytes()))
            .await
            .expect("connect");

        let res = srv_handle.await.expect("join");
        assert!(matches!(res, Err(Error::Network(_))), "got {res:?}");
    }
}
