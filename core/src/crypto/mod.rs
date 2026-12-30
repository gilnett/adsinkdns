pub mod admin_auth;

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use rand::Rng;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::Zeroize;

use crate::error::{Error, Result};

pub const KEY_SIZE: usize = 32;
pub const NONCE_SIZE: usize = 12;

const EPHEMERAL_SIG_DOMAIN: &[u8] = b"adsinkdns-x25519-ephemeral-v1";
const ECDH_SESSION_KEY_CTX: &str = "adsinkdns v1 x25519 session key";
const ECDH_I2R_KEY_CTX: &str = "adsinkdns v1 initiator-to-responder";
const ECDH_R2I_KEY_CTX: &str = "adsinkdns v1 responder-to-initiator";
const LEGACY_SESSION_KEY_CTX: &str = "adsinkdns v1 legacy session key";

pub(crate) fn random_bytes<const N: usize>() -> [u8; N]
where
    rand::distributions::Standard: rand::distributions::Distribution<[u8; N]>,
{
    OsRng.gen()
}

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut s, "{byte:02x}");
    }
    s
}

pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Clone)]
pub struct IdentityKeyPair {
    signing_key: SigningKey,
    verifying_key: VerifyingKey,
}

impl std::fmt::Debug for IdentityKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentityKeyPair")
            .field("public_key_hex", &self.public_key_hex())
            .finish_non_exhaustive()
    }
}

impl IdentityKeyPair {
    pub fn generate() -> Self {
        let mut seed = random_bytes::<32>();
        let signing_key = SigningKey::from_bytes(&seed);
        seed.zeroize();
        let verifying_key = signing_key.verifying_key();
        Self {
            signing_key,
            verifying_key,
        }
    }

    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(bytes);
        let verifying_key = signing_key.verifying_key();
        Self {
            signing_key,
            verifying_key,
        }
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        self.signing_key.to_bytes()
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.verifying_key.to_bytes()
    }

    pub fn public_key_hex(&self) -> String {
        encode_hex(&self.public_key_bytes())
    }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        let signature: Signature = self.signing_key.sign(message);
        signature.to_bytes()
    }

    pub fn verify(
        public_key_bytes: &[u8; 32],
        message: &[u8],
        signature_bytes: &[u8; 64],
    ) -> Result<()> {
        let verifying_key = VerifyingKey::from_bytes(public_key_bytes)
            .map_err(|e| Error::Crypto(format!("Invalid public key: {e}")))?;
        let signature = Signature::from_bytes(signature_bytes);
        verifying_key
            .verify(message, &signature)
            .map_err(|e| Error::Crypto(format!("Signature verification failed: {e}")))
    }
}

pub struct EphemeralKeyPair {
    secret: StaticSecret,
    public: X25519PublicKey,
}

impl std::fmt::Debug for EphemeralKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EphemeralKeyPair")
            .field("public_key_hex", &encode_hex(&self.public_key_bytes()))
            .finish_non_exhaustive()
    }
}

impl EphemeralKeyPair {
    pub fn generate() -> Self {
        let mut secret_bytes = random_bytes::<32>();
        let secret = StaticSecret::from(secret_bytes);
        secret_bytes.zeroize();
        let public = X25519PublicKey::from(&secret);
        Self { secret, public }
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        *self.public.as_bytes()
    }

    pub fn diffie_hellman(&self, peer_public_bytes: &[u8; 32]) -> Result<[u8; 32]> {
        let peer_public = X25519PublicKey::from(*peer_public_bytes);
        let shared = self.secret.diffie_hellman(&peer_public);
        if !shared.was_contributory() {
            return Err(Error::Crypto(
                "Non-contributory X25519 peer public key".into(),
            ));
        }
        Ok(*shared.as_bytes())
    }

    pub fn sign_public(&self, identity: &IdentityKeyPair, context: &[u8]) -> SignedEphemeralPublic {
        let identity_pk = identity.public_key_bytes();
        let ephemeral_pk = self.public_key_bytes();
        let transcript = build_ephemeral_transcript(&identity_pk, &ephemeral_pk, context);
        let signature = identity.sign(&transcript);
        SignedEphemeralPublic {
            identity_pk,
            ephemeral_pk,
            signature,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedEphemeralPublic {
    pub identity_pk: [u8; 32],
    pub ephemeral_pk: [u8; 32],
    pub signature: [u8; 64],
}

impl SignedEphemeralPublic {
    pub fn verify(&self, context: &[u8]) -> Result<()> {
        let transcript = build_ephemeral_transcript(&self.identity_pk, &self.ephemeral_pk, context);
        IdentityKeyPair::verify(&self.identity_pk, &transcript, &self.signature)
    }

    pub fn verify_expected_identity(
        &self,
        expected_identity_pk: &[u8; 32],
        context: &[u8],
    ) -> Result<()> {
        if !constant_time_eq(&self.identity_pk, expected_identity_pk) {
            return Err(Error::AuthMismatch {
                expected: encode_hex(expected_identity_pk),
                actual: encode_hex(&self.identity_pk),
            });
        }
        self.verify(context)
    }

    pub fn to_bytes(&self) -> [u8; 128] {
        let mut out = [0u8; 128];
        out[..32].copy_from_slice(&self.identity_pk);
        out[32..64].copy_from_slice(&self.ephemeral_pk);
        out[64..128].copy_from_slice(&self.signature);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 128 {
            return Err(Error::MalformedPayload(format!(
                "SignedEphemeralPublic must be 128 bytes, got {}",
                bytes.len()
            )));
        }
        let mut identity_pk = [0u8; 32];
        let mut ephemeral_pk = [0u8; 32];
        let mut signature = [0u8; 64];
        identity_pk.copy_from_slice(&bytes[..32]);
        ephemeral_pk.copy_from_slice(&bytes[32..64]);
        signature.copy_from_slice(&bytes[64..128]);
        Ok(Self {
            identity_pk,
            ephemeral_pk,
            signature,
        })
    }
}

fn build_ephemeral_transcript(
    identity_pk: &[u8; 32],
    ephemeral_pk: &[u8; 32],
    context: &[u8],
) -> Vec<u8> {
    let mut transcript =
        Vec::with_capacity(EPHEMERAL_SIG_DOMAIN.len() + 32 + 32 + 4 + context.len());
    transcript.extend_from_slice(EPHEMERAL_SIG_DOMAIN);
    transcript.extend_from_slice(identity_pk);
    transcript.extend_from_slice(ephemeral_pk);
    transcript.extend_from_slice(&(context.len() as u32).to_le_bytes());
    transcript.extend_from_slice(context);
    transcript
}

pub struct SymmetricCipher {
    cipher: ChaCha20Poly1305,
}

impl SymmetricCipher {
    pub fn new(key_bytes: &[u8; KEY_SIZE]) -> Self {
        let key = Key::from_slice(key_bytes);
        let cipher = ChaCha20Poly1305::new(key);
        Self { cipher }
    }

    pub fn encrypt(&self, nonce_bytes: &[u8; NONCE_SIZE], plaintext: &[u8]) -> Result<Vec<u8>> {
        self.encrypt_with_aad(nonce_bytes, plaintext, b"")
    }

    pub fn encrypt_with_aad(
        &self,
        nonce_bytes: &[u8; NONCE_SIZE],
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>> {
        let nonce = Nonce::from_slice(nonce_bytes);
        self.cipher
            .encrypt(
                nonce,
                chacha20poly1305::aead::Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|e| Error::Crypto(format!("Encryption error: {e}")))
    }

    pub fn decrypt(&self, nonce_bytes: &[u8; NONCE_SIZE], ciphertext: &[u8]) -> Result<Vec<u8>> {
        self.decrypt_with_aad(nonce_bytes, ciphertext, b"")
    }

    pub fn decrypt_with_aad(
        &self,
        nonce_bytes: &[u8; NONCE_SIZE],
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>> {
        let nonce = Nonce::from_slice(nonce_bytes);
        self.cipher
            .decrypt(
                nonce,
                chacha20poly1305::aead::Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|e| Error::Crypto(format!("Decryption error: {e}")))
    }

    pub fn generate_nonce() -> [u8; NONCE_SIZE] {
        random_bytes::<NONCE_SIZE>()
    }
}

pub fn hash_blake3(data: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(data);
    *hasher.finalize().as_bytes()
}

pub fn derive_session_key(
    ephemeral_secret: &[u8],
    peer_public: &[u8],
    salt: &[u8],
) -> [u8; KEY_SIZE] {
    let mut transcript =
        Vec::with_capacity(4 + ephemeral_secret.len() + 4 + peer_public.len() + 4 + salt.len());
    transcript.extend_from_slice(&(ephemeral_secret.len() as u32).to_le_bytes());
    transcript.extend_from_slice(ephemeral_secret);
    transcript.extend_from_slice(&(peer_public.len() as u32).to_le_bytes());
    transcript.extend_from_slice(peer_public);
    transcript.extend_from_slice(&(salt.len() as u32).to_le_bytes());
    transcript.extend_from_slice(salt);
    blake3::derive_key(LEGACY_SESSION_KEY_CTX, &transcript)
}

pub fn derive_ecdh_session_key(
    shared_secret: &[u8; 32],
    pk_a: &[u8; 32],
    pk_b: &[u8; 32],
    salt: &[u8],
) -> [u8; KEY_SIZE] {
    let (first_pk, second_pk) = if pk_a <= pk_b {
        (pk_a, pk_b)
    } else {
        (pk_b, pk_a)
    };

    let mut transcript = Vec::with_capacity(32 + 32 + 32 + 4 + salt.len());
    transcript.extend_from_slice(shared_secret);
    transcript.extend_from_slice(first_pk);
    transcript.extend_from_slice(second_pk);
    transcript.extend_from_slice(&(salt.len() as u32).to_le_bytes());
    transcript.extend_from_slice(salt);

    blake3::derive_key(ECDH_SESSION_KEY_CTX, &transcript)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectionalSessionKeys {
    pub send_key: [u8; KEY_SIZE],
    pub recv_key: [u8; KEY_SIZE],
}

pub fn derive_directional_keys(
    shared_secret: &[u8; 32],
    initiator_ephemeral_pk: &[u8; 32],
    responder_ephemeral_pk: &[u8; 32],
    is_initiator: bool,
    salt: &[u8],
) -> DirectionalSessionKeys {
    let mut transcript = Vec::with_capacity(32 + 32 + 32 + 4 + salt.len());
    transcript.extend_from_slice(shared_secret);
    transcript.extend_from_slice(initiator_ephemeral_pk);
    transcript.extend_from_slice(responder_ephemeral_pk);
    transcript.extend_from_slice(&(salt.len() as u32).to_le_bytes());
    transcript.extend_from_slice(salt);

    let i2r_key = blake3::derive_key(ECDH_I2R_KEY_CTX, &transcript);
    let r2i_key = blake3::derive_key(ECDH_R2I_KEY_CTX, &transcript);

    if is_initiator {
        DirectionalSessionKeys {
            send_key: i2r_key,
            recv_key: r2i_key,
        }
    } else {
        DirectionalSessionKeys {
            send_key: r2i_key,
            recv_key: i2r_key,
        }
    }
}

pub fn derive_ecdh_session_key_with_identities(
    shared_secret: &[u8; 32],
    pk_a: &[u8; 32],
    pk_b: &[u8; 32],
    initiator_identity_pk: &[u8; 32],
    responder_identity_pk: &[u8; 32],
    salt: &[u8],
) -> [u8; KEY_SIZE] {
    let (first_pk, second_pk) = if pk_a <= pk_b {
        (pk_a, pk_b)
    } else {
        (pk_b, pk_a)
    };

    let mut transcript = Vec::with_capacity(32 * 5 + 4 + salt.len());
    transcript.extend_from_slice(shared_secret);
    transcript.extend_from_slice(first_pk);
    transcript.extend_from_slice(second_pk);
    transcript.extend_from_slice(initiator_identity_pk);
    transcript.extend_from_slice(responder_identity_pk);
    transcript.extend_from_slice(&(salt.len() as u32).to_le_bytes());
    transcript.extend_from_slice(salt);

    blake3::derive_key(ECDH_SESSION_KEY_CTX, &transcript)
}

pub fn derive_directional_keys_with_identities(
    shared_secret: &[u8; 32],
    initiator_ephemeral_pk: &[u8; 32],
    responder_ephemeral_pk: &[u8; 32],
    initiator_identity_pk: &[u8; 32],
    responder_identity_pk: &[u8; 32],
    is_initiator: bool,
    salt: &[u8],
) -> DirectionalSessionKeys {
    let mut transcript = Vec::with_capacity(32 * 5 + 4 + salt.len());
    transcript.extend_from_slice(shared_secret);
    transcript.extend_from_slice(initiator_ephemeral_pk);
    transcript.extend_from_slice(responder_ephemeral_pk);
    transcript.extend_from_slice(initiator_identity_pk);
    transcript.extend_from_slice(responder_identity_pk);
    transcript.extend_from_slice(&(salt.len() as u32).to_le_bytes());
    transcript.extend_from_slice(salt);

    let i2r_key = blake3::derive_key(ECDH_I2R_KEY_CTX, &transcript);
    let r2i_key = blake3::derive_key(ECDH_R2I_KEY_CTX, &transcript);

    if is_initiator {
        DirectionalSessionKeys {
            send_key: i2r_key,
            recv_key: r2i_key,
        }
    } else {
        DirectionalSessionKeys {
            send_key: r2i_key,
            recv_key: i2r_key,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn test_ut_crypto_01_ed25519_keypair_generation() {
        let kp_a = IdentityKeyPair::generate();
        let kp_b = IdentityKeyPair::generate();

        let pub_a = kp_a.public_key_bytes();
        let sec_a = kp_a.to_bytes();

        assert_ne!(pub_a, [0u8; 32]);
        assert_ne!(sec_a, [0u8; 32]);
        assert_ne!(pub_a, kp_b.public_key_bytes());
        assert_eq!(kp_a.public_key_hex().len(), 64);

        let restored = IdentityKeyPair::from_bytes(&sec_a);
        assert_eq!(restored.public_key_bytes(), pub_a);
        assert_eq!(restored.to_bytes(), sec_a);
    }

    #[test]
    fn test_ut_crypto_02_identity_signature_flow() {
        let identity = IdentityKeyPair::generate();
        let message = vec![0xABu8; 1024];
        let signature = identity.sign(&message);
        let pub_bytes = identity.public_key_bytes();

        assert_eq!(signature.len(), 64);
        assert!(IdentityKeyPair::verify(&pub_bytes, &message, &signature).is_ok());
    }

    #[test]
    fn test_ut_crypto_03_reject_tampered_message_signature() {
        let identity = IdentityKeyPair::generate();
        let message = vec![0x55u8; 1024];
        let signature = identity.sign(&message);
        let pub_bytes = identity.public_key_bytes();

        let mut tampered = message;
        tampered[512] ^= 0x01;

        let err = IdentityKeyPair::verify(&pub_bytes, &tampered, &signature)
            .expect_err("tampered message must fail verification");
        assert!(matches!(err, Error::Crypto(_)));
    }

    #[test]
    fn test_ut_crypto_04_reject_wrong_public_key_signature() {
        let identity_a = IdentityKeyPair::generate();
        let identity_b = IdentityKeyPair::generate();
        let message = b"adsinkdns peer authorization payload";
        let signature = identity_a.sign(message);

        let err = IdentityKeyPair::verify(&identity_b.public_key_bytes(), message, &signature)
            .expect_err("wrong public key must fail verification");
        assert!(matches!(err, Error::Crypto(_)));
    }

    #[test]
    fn test_ut_crypto_05_symmetric_encryption_roundtrip_64k() {
        let key = hash_blake3(b"test-ut-crypto-05-key");
        let cipher = SymmetricCipher::new(&key);
        let nonce = SymmetricCipher::generate_nonce();
        let secret_data = vec![0x3Cu8; 64 * 1024];

        let ciphertext = cipher
            .encrypt(&nonce, &secret_data)
            .expect("invariant: encryption succeeds");
        assert_ne!(&ciphertext[..], &secret_data[..]);

        let plaintext = cipher
            .decrypt(&nonce, &ciphertext)
            .expect("invariant: decryption succeeds");
        assert_eq!(plaintext, secret_data);
    }

    #[test]
    fn test_ut_crypto_06_detect_ciphertext_and_tag_tampering() {
        let key = hash_blake3(b"test-ut-crypto-06-key");
        let wrong_key = hash_blake3(b"test-ut-crypto-06-wrong-key");
        let cipher = SymmetricCipher::new(&key);
        let wrong_cipher = SymmetricCipher::new(&wrong_key);
        let nonce = SymmetricCipher::generate_nonce();
        let mut wrong_nonce = nonce;
        wrong_nonce[0] ^= 0xFF;
        let plaintext = b"authentic privacy payload";

        let ciphertext = cipher.encrypt(&nonce, plaintext).expect("encrypt");

        // Flip 1 byte in ciphertext body
        let mut tampered_body = ciphertext.clone();
        tampered_body[0] ^= 0x01;
        assert!(matches!(
            cipher.decrypt(&nonce, &tampered_body),
            Err(Error::Crypto(_))
        ));

        // Flip 1 byte in Poly1305 tag (last 16 bytes)
        let mut tampered_tag = ciphertext.clone();
        let last_idx = tampered_tag.len() - 1;
        tampered_tag[last_idx] ^= 0x80;
        assert!(matches!(
            cipher.decrypt(&nonce, &tampered_tag),
            Err(Error::Crypto(_))
        ));

        // Wrong key and wrong nonce
        assert!(matches!(
            wrong_cipher.decrypt(&nonce, &ciphertext),
            Err(Error::Crypto(_))
        ));
        assert!(matches!(
            cipher.decrypt(&wrong_nonce, &ciphertext),
            Err(Error::Crypto(_))
        ));
    }

    #[test]
    fn test_ut_crypto_07_unique_csprng_nonces() {
        let mut seen = HashSet::new();
        for _ in 0..256 {
            let nonce = SymmetricCipher::generate_nonce();
            assert!(
                seen.insert(nonce),
                "CSPRNG must produce unique 96-bit nonces"
            );
        }
    }

    #[test]
    fn test_ut_crypto_08_x25519_ecdh_and_key_derivation_symmetry() {
        let id_a = IdentityKeyPair::generate();
        let id_b = IdentityKeyPair::generate();
        let eph_a = EphemeralKeyPair::generate();
        let eph_b = EphemeralKeyPair::generate();
        let context = b"adsinkdns-session-v1";
        let salt = b"ephemeral-salt-01";

        let signed_a = eph_a.sign_public(&id_a, context);
        let signed_b = eph_b.sign_public(&id_b, context);

        // Serialization roundtrip
        let wire_a = signed_a.to_bytes();
        let parsed_a = SignedEphemeralPublic::from_bytes(&wire_a).expect("valid 128-byte wire");
        assert_eq!(parsed_a, signed_a);
        assert!(matches!(
            SignedEphemeralPublic::from_bytes(&wire_a[..127]),
            Err(Error::MalformedPayload(_))
        ));

        // Signature and identity verification
        parsed_a
            .verify_expected_identity(&id_a.public_key_bytes(), context)
            .expect("valid identity and signature");
        signed_b
            .verify_expected_identity(&id_b.public_key_bytes(), context)
            .expect("valid identity and signature");

        // Context mismatch & identity mismatch rejection
        assert!(matches!(
            signed_a.verify(b"wrong-context"),
            Err(Error::Crypto(_))
        ));
        assert!(matches!(
            signed_a.verify_expected_identity(&id_b.public_key_bytes(), context),
            Err(Error::AuthMismatch { .. })
        ));

        // Real X25519 ECDH agreement symmetry
        let shared_ab = eph_a
            .diffie_hellman(&signed_b.ephemeral_pk)
            .expect("valid peer ephemeral pk");
        let shared_ba = eph_b
            .diffie_hellman(&signed_a.ephemeral_pk)
            .expect("valid peer ephemeral pk");
        assert_eq!(shared_ab, shared_ba);

        // Non-contributory all-zero and known low-order X25519 point rejection
        let zero_pk = [0u8; 32];
        assert!(matches!(
            eph_a.diffie_hellman(&zero_pk),
            Err(Error::Crypto(_))
        ));
        let mut low_order_one = [0u8; 32];
        low_order_one[0] = 1;
        assert!(matches!(
            eph_a.diffie_hellman(&low_order_one),
            Err(Error::Crypto(_))
        ));

        // Symmetric ECDH session key derivation K(A, B) == K(B, A)
        let key_ab = derive_ecdh_session_key(
            &shared_ab,
            &signed_a.ephemeral_pk,
            &signed_b.ephemeral_pk,
            salt,
        );
        let key_ba = derive_ecdh_session_key(
            &shared_ba,
            &signed_b.ephemeral_pk,
            &signed_a.ephemeral_pk,
            salt,
        );
        assert_eq!(key_ab, key_ba);
        assert_ne!(key_ab, [0u8; KEY_SIZE]);

        // Directional session keys (initiator send == responder recv and vice versa)
        let dir_init = derive_directional_keys(
            &shared_ab,
            &signed_a.ephemeral_pk,
            &signed_b.ephemeral_pk,
            true,
            salt,
        );
        let dir_resp = derive_directional_keys(
            &shared_ba,
            &signed_a.ephemeral_pk,
            &signed_b.ephemeral_pk,
            false,
            salt,
        );
        assert_eq!(dir_init.send_key, dir_resp.recv_key);
        assert_eq!(dir_init.recv_key, dir_resp.send_key);
        assert_ne!(dir_init.send_key, dir_init.recv_key);

        // Backward-compatible derive_session_key sanity
        let legacy_k = derive_session_key(
            &id_a.public_key_bytes(),
            &id_b.public_key_bytes(),
            b"legacy-salt",
        );
        assert_eq!(legacy_k.len(), KEY_SIZE);
    }
}
