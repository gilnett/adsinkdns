use serde::{Deserialize, Serialize};

use crate::crypto::{constant_time_eq, encode_hex, hash_blake3, random_bytes};
use crate::error::{Error, Result};
use crate::pairing::qr::{hex_to_bytes, QrPairingPayload, QR_PROTOCOL_VERSION};

pub const MAX_SAS_ATTEMPTS: u8 = 3;

/// Computes a deterministic 6-digit Short Authentication String (SAS)
/// from the mutual public keys and ephemeral session transcript.
pub fn compute_sas_code(initiator_pk: &[u8; 32], responder_pk: &[u8; 32], nonce: &[u8]) -> String {
    let mut combined = Vec::with_capacity(32 + 32 + nonce.len());
    // Lexicographically order public keys to ensure both peers calculate identical SAS
    if initiator_pk < responder_pk {
        combined.extend_from_slice(initiator_pk);
        combined.extend_from_slice(responder_pk);
    } else {
        combined.extend_from_slice(responder_pk);
        combined.extend_from_slice(initiator_pk);
    }
    combined.extend_from_slice(nonce);

    let digest = hash_blake3(&combined);
    // Take the first 4 bytes as a big-endian u32, modulo 1,000,000 to get a 6-digit number
    let raw_val = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % 1_000_000;
    format!("{:03}-{:03}", raw_val / 1000, raw_val % 1000)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairingState {
    AwaitingChallengeResponse,
    AwaitingSas { failed_attempts: u8 },
    Verified,
    LockedOut,
    Cancelled,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct PairingChallenge {
    pub v: u32,
    pub challenger_pk_hex: String,
    pub nonce_hex: String,
}

#[derive(Debug, Clone)]
pub struct PairingSession {
    local_pk: [u8; 32],
    peer_pk: Option<[u8; 32]>,
    session_nonce: Vec<u8>,
    sas_code: Option<String>,
    state: PairingState,
}

impl PairingSession {
    pub fn new(local_pk: [u8; 32], peer_pk: [u8; 32], session_nonce: Vec<u8>) -> Self {
        let sas_code = compute_sas_code(&local_pk, &peer_pk, &session_nonce);
        Self {
            local_pk,
            peer_pk: Some(peer_pk),
            session_nonce,
            sas_code: Some(sas_code),
            state: PairingState::AwaitingSas { failed_attempts: 0 },
        }
    }

    pub fn start_clockless_challenge(local_pk: [u8; 32]) -> (Self, PairingChallenge) {
        let nonce = random_bytes::<32>();

        let challenge = PairingChallenge {
            v: QR_PROTOCOL_VERSION,
            challenger_pk_hex: encode_hex(&local_pk),
            nonce_hex: encode_hex(&nonce),
        };

        let session = Self {
            local_pk,
            peer_pk: None,
            session_nonce: nonce.to_vec(),
            sas_code: None,
            state: PairingState::AwaitingChallengeResponse,
        };

        (session, challenge)
    }

    pub fn accept_clockless_response(&mut self, response_json: &str) -> Result<QrPairingPayload> {
        if !matches!(self.state, PairingState::AwaitingChallengeResponse) {
            return Err(Error::MalformedPayload(
                "Pairing session is not awaiting a clockless challenge response".into(),
            ));
        }

        let expected_nonce: [u8; 32] = self.session_nonce.as_slice().try_into().map_err(|_| {
            Error::MalformedPayload("Invalid internal challenge nonce length".into())
        })?;

        let payload = QrPairingPayload::parse_and_verify_clockless(response_json, &expected_nonce)?;
        let peer_pk = hex_to_bytes::<32>(&payload.pk_hex, "peer public key")?;
        let sas_code = compute_sas_code(&self.local_pk, &peer_pk, &self.session_nonce);

        self.peer_pk = Some(peer_pk);
        self.sas_code = Some(sas_code);
        self.state = PairingState::AwaitingSas { failed_attempts: 0 };

        Ok(payload)
    }

    pub fn submit_sas(&mut self, candidate: &str) -> Result<()> {
        match self.state {
            PairingState::LockedOut => Err(Error::RateLimited(
                "SAS verification locked out after 3 failed attempts".into(),
            )),
            PairingState::AwaitingChallengeResponse => Err(Error::MalformedPayload(
                "Pairing session awaiting clockless challenge response".into(),
            )),
            PairingState::Verified | PairingState::Cancelled => Err(Error::MalformedPayload(
                "Pairing session is already finalized".into(),
            )),
            PairingState::AwaitingSas { failed_attempts } => {
                let expected = self.sas_code.as_deref().ok_or_else(|| {
                    Error::MalformedPayload("Pairing session has no SAS code".into())
                })?;

                let trimmed = candidate.trim();
                if constant_time_eq(trimmed.as_bytes(), expected.as_bytes()) {
                    self.state = PairingState::Verified;
                    return Ok(());
                }

                let next = failed_attempts.saturating_add(1);
                if next >= MAX_SAS_ATTEMPTS {
                    self.state = PairingState::LockedOut;
                    Err(Error::AuthMismatch {
                        expected: "6-digit SAS".into(),
                        actual: "mismatch (attempts exhausted)".into(),
                    })
                } else {
                    self.state = PairingState::AwaitingSas {
                        failed_attempts: next,
                    };
                    Err(Error::AuthMismatch {
                        expected: "6-digit SAS".into(),
                        actual: "mismatch".into(),
                    })
                }
            }
        }
    }

    pub fn confirm_sas(&mut self, matched: bool) -> Result<()> {
        match self.state {
            PairingState::LockedOut => Err(Error::RateLimited(
                "SAS verification locked out after 3 failed attempts".into(),
            )),
            PairingState::AwaitingChallengeResponse => Err(Error::MalformedPayload(
                "Pairing session awaiting clockless challenge response".into(),
            )),
            PairingState::Verified | PairingState::Cancelled => Err(Error::MalformedPayload(
                "Pairing session is already finalized".into(),
            )),
            PairingState::AwaitingSas { .. } => {
                if matched {
                    self.state = PairingState::Verified;
                    Ok(())
                } else {
                    self.state = PairingState::Cancelled;
                    Err(Error::AuthMismatch {
                        expected: "user SAS confirmation".into(),
                        actual: "rejected".into(),
                    })
                }
            }
        }
    }

    pub fn state(&self) -> &PairingState {
        &self.state
    }

    pub fn sas_code(&self) -> Option<&str> {
        self.sas_code.as_deref()
    }

    pub fn peer_pk(&self) -> Option<[u8; 32]> {
        self.peer_pk
    }

    pub fn remaining_attempts(&self) -> u8 {
        match self.state {
            PairingState::AwaitingSas { failed_attempts } => {
                MAX_SAS_ATTEMPTS.saturating_sub(failed_attempts)
            }
            PairingState::AwaitingChallengeResponse => MAX_SAS_ATTEMPTS,
            PairingState::LockedOut | PairingState::Verified | PairingState::Cancelled => 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::IdentityKeyPair;

    #[test]
    fn test_ut_pair_06_sas_symmetry() {
        let pk_a = hash_blake3(b"test-sas-pk-a");
        let pk_b = hash_blake3(b"test-sas-pk-b");
        let nonce = b"session_nonce_12345";

        let sas_1 = compute_sas_code(&pk_a, &pk_b, nonce);
        let sas_2 = compute_sas_code(&pk_b, &pk_a, nonce);

        assert_eq!(sas_1, sas_2, "SAS code must match regardless of peer role");
    }

    #[test]
    fn test_ut_pair_07_strict_sas_format() {
        for seed in 0u8..32 {
            let pk_a = hash_blake3(&[b'a', seed]);
            let pk_b = hash_blake3(&[b'b', seed.wrapping_add(1)]);
            let sas = compute_sas_code(&pk_a, &pk_b, &[seed, 0xAA, 0xBB]);
            let bytes = sas.as_bytes();
            assert_eq!(bytes.len(), 7, "SAS format must be 'XXX-XXX'");
            assert_eq!(bytes[3], b'-');
            assert!(bytes[0..3].iter().all(u8::is_ascii_digit));
            assert!(bytes[4..7].iter().all(u8::is_ascii_digit));
        }
    }

    #[test]
    fn test_sas_rate_limit_three_attempts_then_lockout() {
        let pk_a = hash_blake3(b"test-sas-rl-pk-a");
        let pk_b = hash_blake3(b"test-sas-rl-pk-b");
        let mut session = PairingSession::new(pk_a, pk_b, b"nonce-1".to_vec());
        let valid_sas = session.sas_code().expect("sas present").to_string();
        let wrong_sas = if valid_sas == "000-000" {
            "000-001"
        } else {
            "000-000"
        };

        // Attempt 1..3 wrong -> AuthMismatch without leaking real SAS
        for attempt in 1..=3 {
            let err = session
                .submit_sas(wrong_sas)
                .expect_err("wrong SAS must fail");
            match err {
                Error::AuthMismatch { expected, actual } => {
                    assert!(!expected.contains(&valid_sas));
                    assert!(!actual.contains(&valid_sas));
                }
                other => panic!("unexpected error on attempt {attempt}: {other:?}"),
            }
        }

        assert_eq!(session.state(), &PairingState::LockedOut);
        assert_eq!(session.remaining_attempts(), 0);

        // 4th attempt (even with valid SAS!) -> RateLimited
        let lock_err = session
            .submit_sas(&valid_sas)
            .expect_err("4th attempt must be rate-limited");
        assert!(matches!(lock_err, Error::RateLimited(_)));

        // confirm_sas is also blocked once locked out
        assert!(matches!(
            session.confirm_sas(true),
            Err(Error::RateLimited(_))
        ));
    }

    #[test]
    fn test_sas_succeeds_on_third_attempt() {
        let pk_a = hash_blake3(b"test-sas-3rd-pk-a");
        let pk_b = hash_blake3(b"test-sas-3rd-pk-b");
        let mut session = PairingSession::new(pk_a, pk_b, b"nonce-2".to_vec());
        let valid_sas = session.sas_code().expect("sas present").to_string();
        let wrong_sas = if valid_sas == "999-999" {
            "999-998"
        } else {
            "999-999"
        };

        assert!(matches!(
            session.submit_sas(wrong_sas),
            Err(Error::AuthMismatch { .. })
        ));
        assert_eq!(session.remaining_attempts(), 2);
        assert!(matches!(
            session.submit_sas(wrong_sas),
            Err(Error::AuthMismatch { .. })
        ));
        assert_eq!(session.remaining_attempts(), 1);

        session
            .submit_sas(&format!("  {valid_sas}  "))
            .expect("3rd attempt with valid SAS succeeds");
        assert_eq!(session.state(), &PairingState::Verified);
    }

    #[test]
    fn test_clockless_challenge_response_flow_and_replay_rejection() {
        let initiator_id = IdentityKeyPair::generate();
        let responder_id = IdentityKeyPair::generate();

        let (mut initiator_session, challenge) =
            PairingSession::start_clockless_challenge(initiator_id.public_key_bytes());
        assert_eq!(
            initiator_session.state(),
            &PairingState::AwaitingChallengeResponse
        );

        let challenge_nonce = hex_to_bytes::<32>(&challenge.nonce_hex, "challenge").expect("hex");

        // Responder builds a signed challenge-response payload with a severely skewed RTC (timestamp = 1, > 180s off)
        let response_payload = QrPairingPayload::build_signed(
            "dev_android_offline".into(),
            "Android Offline".into(),
            "192.168.49.2".into(),
            42424,
            1,
            &responder_id,
            None,
            Some(challenge.nonce_hex.clone()),
        )
        .expect("create challenge response with skewed clock");
        let response_json = response_payload.to_json().expect("json");

        // Regular time-window parse_and_verify rejects clockless payloads
        assert!(matches!(
            QrPairingPayload::parse_and_verify(&response_json, response_payload.timestamp),
            Err(Error::MalformedPayload(_))
        ));

        // Wrong challenge nonce is rejected
        let wrong_nonce = hash_blake3(b"test-wrong-challenge-nonce");
        assert!(matches!(
            QrPairingPayload::parse_and_verify_clockless(&response_json, &wrong_nonce),
            Err(Error::AuthMismatch { .. })
        ));

        // Initiator accepts clockless response once
        let accepted = initiator_session
            .accept_clockless_response(&response_json)
            .expect("clockless response accepted");
        assert_eq!(accepted.dev_id, "dev_android_offline");
        assert_eq!(
            initiator_session.state(),
            &PairingState::AwaitingSas { failed_attempts: 0 }
        );

        // Responder computes identical SAS using the challenge nonce
        let responder_sas = compute_sas_code(
            &responder_id.public_key_bytes(),
            &initiator_id.public_key_bytes(),
            &challenge_nonce,
        );
        assert_eq!(initiator_session.sas_code(), Some(responder_sas.as_str()));

        // Replay of accept_clockless_response fails (single-use challenge state)
        assert!(matches!(
            initiator_session.accept_clockless_response(&response_json),
            Err(Error::MalformedPayload(_))
        ));

        // Confirm SAS completes pairing
        initiator_session
            .confirm_sas(true)
            .expect("SAS confirmation succeeds");
        assert_eq!(initiator_session.state(), &PairingState::Verified);
    }
}
