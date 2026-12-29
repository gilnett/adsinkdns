use std::net::SocketAddr;
use std::time::Duration;

use bytes::{Buf, BufMut, BytesMut};
use rand::rngs::OsRng;
use rand::RngCore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, ToSocketAddrs};

use crate::crypto::{
    derive_directional_keys_with_identities, derive_ecdh_session_key_with_identities, hash_blake3,
    DirectionalSessionKeys, EphemeralKeyPair, IdentityKeyPair, SignedEphemeralPublic, KEY_SIZE,
};
use crate::error::{Error, Result};
use crate::pairing::sas::compute_sas_code;

const HANDSHAKE_CONTEXT: &[u8] = b"adsinkdns-peer-session-v1";
const HANDSHAKE_HELLO_LEN: usize = 128 + 32;
pub const MAX_HANDSHAKE_FRAME_LEN: usize = 4096;
const HANDSHAKE_IO_TIMEOUT: Duration = Duration::from_secs(10);

pub struct PeerSession {
    stream: TcpStream,
    peer_addr: SocketAddr,
    peer_public_key: [u8; 32],
    sas_code: String,
    session_key: [u8; KEY_SIZE],
    directional_keys: DirectionalSessionKeys,
    transcript_nonce: [u8; 32],
    is_initiator: bool,
}

impl std::fmt::Debug for PeerSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerSession")
            .field("peer_addr", &self.peer_addr)
            .field("sas_code", &self.sas_code)
            .field("is_initiator", &self.is_initiator)
            .finish_non_exhaustive()
    }
}

impl PeerSession {
    pub fn sas_code(&self) -> &str {
        &self.sas_code
    }

    pub fn session_key(&self) -> &[u8; KEY_SIZE] {
        &self.session_key
    }

    pub fn transcript_nonce(&self) -> &[u8; 32] {
        &self.transcript_nonce
    }

    pub fn peer_public_key(&self) -> [u8; 32] {
        self.peer_public_key
    }

    pub fn directional_keys(&self) -> &DirectionalSessionKeys {
        &self.directional_keys
    }

    pub fn is_initiator(&self) -> bool {
        self.is_initiator
    }

    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    pub fn into_stream(self) -> TcpStream {
        self.stream
    }

    pub(crate) fn split_parts(
        self,
    ) -> (
        TcpStream,
        DirectionalSessionKeys,
        [u8; 32],
        String,
        [u8; 32],
    ) {
        (
            self.stream,
            self.directional_keys,
            self.peer_public_key,
            self.sas_code,
            self.transcript_nonce,
        )
    }
}

pub struct PeerSessionListener {
    listener: TcpListener,
    local_addr: SocketAddr,
    identity: IdentityKeyPair,
}

impl PeerSessionListener {
    pub async fn bind(addr: impl ToSocketAddrs, identity: IdentityKeyPair) -> Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        Ok(Self {
            listener,
            local_addr,
            identity,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn accept(&self) -> Result<PeerSession> {
        self.accept_expected(None).await
    }

    pub async fn accept_expected(&self, expected_peer_pk: Option<[u8; 32]>) -> Result<PeerSession> {
        let (stream, peer_addr) = self.listener.accept().await?;
        let _ = stream.set_nodelay(true);
        tokio::time::timeout(
            HANDSHAKE_IO_TIMEOUT,
            perform_responder_handshake(stream, peer_addr, &self.identity, expected_peer_pk),
        )
        .await
        .map_err(|_| Error::Network("Peer session handshake timed out".into()))?
    }
}

pub struct PeerSessionClient;

impl PeerSessionClient {
    pub async fn connect(
        addr: impl ToSocketAddrs,
        identity: IdentityKeyPair,
        expected_peer_pk: Option<[u8; 32]>,
    ) -> Result<PeerSession> {
        Self::connect_with_timeout(addr, identity, expected_peer_pk, HANDSHAKE_IO_TIMEOUT).await
    }

    pub async fn connect_with_timeout(
        addr: impl ToSocketAddrs,
        identity: IdentityKeyPair,
        expected_peer_pk: Option<[u8; 32]>,
        timeout: Duration,
    ) -> Result<PeerSession> {
        let fut = async move {
            let stream = TcpStream::connect(addr).await?;
            let _ = stream.set_nodelay(true);
            let peer_addr = stream.peer_addr()?;
            perform_initiator_handshake(stream, peer_addr, &identity, expected_peer_pk).await
        };
        tokio::time::timeout(timeout, fut)
            .await
            .map_err(|_| Error::Network("Peer session connection timed out".into()))?
    }
}

async fn perform_initiator_handshake(
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    identity: &IdentityKeyPair,
    expected_peer_pk: Option<[u8; 32]>,
) -> Result<PeerSession> {
    let local_eph = EphemeralKeyPair::generate();
    let local_signed = local_eph.sign_public(identity, HANDSHAKE_CONTEXT);
    let mut local_nonce = [0u8; 32];
    OsRng.fill_bytes(&mut local_nonce);

    send_hello_frame(&mut stream, &local_signed, &local_nonce).await?;
    let (peer_signed, peer_nonce) = recv_hello_frame(&mut stream).await?;

    if let Some(expected_pk) = expected_peer_pk {
        peer_signed.verify_expected_identity(&expected_pk, HANDSHAKE_CONTEXT)?;
    } else {
        peer_signed.verify(HANDSHAKE_CONTEXT)?;
    }

    let shared_secret = local_eph.diffie_hellman(&peer_signed.ephemeral_pk)?;
    let transcript_nonce = compute_transcript_nonce(&local_nonce, &peer_nonce);
    let session_key = derive_ecdh_session_key_with_identities(
        &shared_secret,
        &local_signed.ephemeral_pk,
        &peer_signed.ephemeral_pk,
        &identity.public_key_bytes(),
        &peer_signed.identity_pk,
        &transcript_nonce,
    );
    let directional_keys = derive_directional_keys_with_identities(
        &shared_secret,
        &local_signed.ephemeral_pk,
        &peer_signed.ephemeral_pk,
        &identity.public_key_bytes(),
        &peer_signed.identity_pk,
        true,
        &transcript_nonce,
    );
    let sas_code = compute_sas_code(
        &identity.public_key_bytes(),
        &peer_signed.identity_pk,
        &transcript_nonce,
    );

    Ok(PeerSession {
        stream,
        peer_addr,
        peer_public_key: peer_signed.identity_pk,
        sas_code,
        session_key,
        directional_keys,
        transcript_nonce,
        is_initiator: true,
    })
}

async fn perform_responder_handshake(
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    identity: &IdentityKeyPair,
    expected_peer_pk: Option<[u8; 32]>,
) -> Result<PeerSession> {
    let (peer_signed, peer_nonce) = recv_hello_frame(&mut stream).await?;

    if let Some(expected_pk) = expected_peer_pk {
        peer_signed.verify_expected_identity(&expected_pk, HANDSHAKE_CONTEXT)?;
    } else {
        peer_signed.verify(HANDSHAKE_CONTEXT)?;
    }

    let local_eph = EphemeralKeyPair::generate();
    let local_signed = local_eph.sign_public(identity, HANDSHAKE_CONTEXT);
    let mut local_nonce = [0u8; 32];
    OsRng.fill_bytes(&mut local_nonce);

    send_hello_frame(&mut stream, &local_signed, &local_nonce).await?;

    let shared_secret = local_eph.diffie_hellman(&peer_signed.ephemeral_pk)?;
    let transcript_nonce = compute_transcript_nonce(&peer_nonce, &local_nonce);
    let session_key = derive_ecdh_session_key_with_identities(
        &shared_secret,
        &peer_signed.ephemeral_pk,
        &local_signed.ephemeral_pk,
        &peer_signed.identity_pk,
        &identity.public_key_bytes(),
        &transcript_nonce,
    );
    let directional_keys = derive_directional_keys_with_identities(
        &shared_secret,
        &peer_signed.ephemeral_pk,
        &local_signed.ephemeral_pk,
        &peer_signed.identity_pk,
        &identity.public_key_bytes(),
        false,
        &transcript_nonce,
    );
    let sas_code = compute_sas_code(
        &peer_signed.identity_pk,
        &identity.public_key_bytes(),
        &transcript_nonce,
    );

    Ok(PeerSession {
        stream,
        peer_addr,
        peer_public_key: peer_signed.identity_pk,
        sas_code,
        session_key,
        directional_keys,
        transcript_nonce,
        is_initiator: false,
    })
}

fn compute_transcript_nonce(client_nonce: &[u8; 32], server_nonce: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(client_nonce);
    buf[32..].copy_from_slice(server_nonce);
    hash_blake3(&buf)
}

async fn send_hello_frame(
    stream: &mut TcpStream,
    signed: &SignedEphemeralPublic,
    nonce: &[u8; 32],
) -> Result<()> {
    let mut buf = BytesMut::with_capacity(4 + HANDSHAKE_HELLO_LEN);
    buf.put_u32(HANDSHAKE_HELLO_LEN as u32);
    buf.put_slice(&signed.to_bytes());
    buf.put_slice(nonce);
    stream.write_all(&buf).await?;
    stream.flush().await?;
    Ok(())
}

async fn recv_hello_frame(stream: &mut TcpStream) -> Result<(SignedEphemeralPublic, [u8; 32])> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let frame_len = u32::from_be_bytes(len_buf) as usize;
    if frame_len != HANDSHAKE_HELLO_LEN || frame_len > MAX_HANDSHAKE_FRAME_LEN {
        return Err(Error::MalformedPayload(format!(
            "Invalid handshake frame length: {frame_len}"
        )));
    }

    let mut payload = BytesMut::zeroed(frame_len);
    stream.read_exact(&mut payload).await?;

    let signed = SignedEphemeralPublic::from_bytes(&payload[..128])?;
    payload.advance(128);
    let mut nonce = [0u8; 32];
    payload.copy_to_slice(&mut nonce);

    Ok((signed, nonce))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_peer_session_mutual_auth_and_mismatch_rejection() {
        let id_srv = IdentityKeyPair::generate();
        let id_cli = IdentityKeyPair::generate();
        let id_wrong = IdentityKeyPair::generate();

        let listener = PeerSessionListener::bind("127.0.0.1:0", id_srv.clone())
            .await
            .expect("bind");
        let addr = listener.local_addr();

        let srv_task = tokio::spawn(async move { listener.accept().await });
        let cli_sess =
            PeerSessionClient::connect(addr, id_cli.clone(), Some(id_srv.public_key_bytes()))
                .await
                .expect("connect");
        let srv_sess = srv_task.await.expect("join").expect("accept");

        assert_eq!(cli_sess.sas_code(), srv_sess.sas_code());
        assert_eq!(cli_sess.session_key(), srv_sess.session_key());
        assert_eq!(cli_sess.transcript_nonce(), srv_sess.transcript_nonce());
        assert_eq!(
            cli_sess.directional_keys().send_key,
            srv_sess.directional_keys().recv_key
        );
        assert_eq!(
            cli_sess.directional_keys().recv_key,
            srv_sess.directional_keys().send_key
        );

        // Wrong expected key fails
        let listener2 = PeerSessionListener::bind("127.0.0.1:0", id_srv)
            .await
            .expect("bind2");
        let addr2 = listener2.local_addr();
        let srv_task2 = tokio::spawn(async move { listener2.accept().await });
        let err = PeerSessionClient::connect(addr2, id_cli, Some(id_wrong.public_key_bytes()))
            .await
            .expect_err("wrong peer key must fail");
        assert!(matches!(err, Error::AuthMismatch { .. }));
        let _ = srv_task2.await;
    }
}
