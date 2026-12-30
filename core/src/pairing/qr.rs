use qrcode::{Color, EcLevel, QrCode};
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::crypto::{
    constant_time_eq, encode_hex, hash_blake3, IdentityKeyPair, SymmetricCipher, KEY_SIZE,
    NONCE_SIZE,
};
use crate::error::{Error, Result};
use crate::net::LanRouteFilter;

pub const QR_PROTOCOL_VERSION: u32 = 1;
pub const PAIRING_WINDOW_SECONDS: u64 = 180;

pub const CONFIG_SYNC_VERSION: u8 = 1;
pub const CONFIG_SYNC_CODE_PREFIX: &str = "PS1:";
pub const CONFIG_SYNC_AD2_PREFIX: &str = "AD2:";
pub const CONFIG_SYNC_AD2_MAGIC: u8 = 0xAD;
pub const CONFIG_FLAG_DARK_THEME: u8 = 0x01;
pub const CONFIG_FLAG_KILL_SWITCH: u8 = 0x02;
pub const CONFIG_FLAG_SCREEN_OFF_CUTOFF: u8 = 0x04;
pub const CONFIG_FLAG_SAFE_SEARCH: u8 = 0x08;
pub const CONFIG_FLAG_INCLUDE_SETTINGS: u8 = 0x10;

const PAIRING_TRANSCRIPT_DOMAIN: &[u8] = b"adsinkdns-qr-pairing-v1";
const CAPSULE_TRANSCRIPT_DOMAIN: &[u8] = b"adsinkdns-qr-capsule-v1";
const CONFIG_SYNC_TRANSCRIPT_DOMAIN: &[u8] = b"adsinkdns-config-sync-v1";
const CONFIG_SHORT_MAC_DOMAIN: &[u8] = b"adsinkdns-ps1-short-mac-v1";

const MAX_SYNC_RAW_BYTES: usize = 64 * 1024;
const MAX_DEVICE_NAME_CHARS: usize = 128;
const MAX_CUSTOM_URL_BYTES: usize = 2048;
const MAX_DOMAIN_BYTES: usize = 253;

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct AdhocNetworkInfo {
    pub ssid: String,
    pub psk: String,
    pub channel: u8,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct QrPairingPayload {
    pub v: u32,
    pub dev_id: String,
    pub dev_name: String,
    pub ip: String,
    pub port: u16,
    pub pk_hex: String,
    pub timestamp: u64,
    pub signature_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub adhoc: Option<AdhocNetworkInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub challenge_nonce_hex: Option<String>,
}

impl QrPairingPayload {
    pub fn create(
        dev_id: String,
        dev_name: String,
        ip: String,
        port: u16,
        identity: &IdentityKeyPair,
        adhoc: Option<AdhocNetworkInfo>,
    ) -> Result<Self> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| Error::Crypto(format!("System clock error: {e}")))?
            .as_secs();

        Self::build_signed(dev_id, dev_name, ip, port, now, identity, adhoc, None)
    }

    pub fn create_challenge_response(
        dev_id: String,
        dev_name: String,
        ip: String,
        port: u16,
        identity: &IdentityKeyPair,
        adhoc: Option<AdhocNetworkInfo>,
        challenge_nonce: &[u8; 32],
    ) -> Result<Self> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        Self::build_signed(
            dev_id,
            dev_name,
            ip,
            port,
            now,
            identity,
            adhoc,
            Some(encode_hex(challenge_nonce)),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn build_signed(
        dev_id: String,
        dev_name: String,
        ip: String,
        port: u16,
        timestamp: u64,
        identity: &IdentityKeyPair,
        adhoc: Option<AdhocNetworkInfo>,
        challenge_nonce_hex: Option<String>,
    ) -> Result<Self> {
        let pk_hex = identity.public_key_hex();
        let mut payload = Self {
            v: QR_PROTOCOL_VERSION,
            dev_id,
            dev_name,
            ip,
            port,
            pk_hex,
            timestamp,
            signature_hex: String::new(),
            adhoc,
            challenge_nonce_hex,
        };
        let transcript = payload.signing_transcript();
        let signature = identity.sign(&transcript);
        payload.signature_hex = encode_hex(&signature);
        Ok(payload)
    }

    fn signing_transcript(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(PAIRING_TRANSCRIPT_DOMAIN);
        buf.extend_from_slice(&self.v.to_le_bytes());
        push_len_prefixed_str(&mut buf, &self.dev_id);
        push_len_prefixed_str(&mut buf, &self.dev_name);
        push_len_prefixed_str(&mut buf, &self.ip);
        buf.extend_from_slice(&self.port.to_le_bytes());
        push_len_prefixed_str(&mut buf, &self.pk_hex);
        buf.extend_from_slice(&self.timestamp.to_le_bytes());
        match &self.adhoc {
            None => buf.push(0),
            Some(info) => {
                buf.push(1);
                push_len_prefixed_str(&mut buf, &info.ssid);
                push_len_prefixed_str(&mut buf, &info.psk);
                buf.push(info.channel);
            }
        }
        match &self.challenge_nonce_hex {
            None => buf.push(0),
            Some(nonce_hex) => {
                buf.push(1);
                push_len_prefixed_str(&mut buf, nonce_hex);
            }
        }
        buf
    }

    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string(self).map_err(Error::Serialization)
    }

    pub fn parse_and_verify(json_str: &str, current_time: u64) -> Result<Self> {
        let payload: Self = serde_json::from_str(json_str)?;

        if payload.v != QR_PROTOCOL_VERSION {
            return Err(Error::MalformedPayload(format!(
                "Unsupported QR protocol version: {}",
                payload.v
            )));
        }

        if payload.challenge_nonce_hex.is_some() {
            return Err(Error::MalformedPayload(
                "Clockless challenge-response payload requires parse_and_verify_clockless".into(),
            ));
        }

        let elapsed = current_time.abs_diff(payload.timestamp);

        if elapsed > PAIRING_WINDOW_SECONDS {
            return Err(Error::TokenExpired(format!(
                "QR code expired: age is {elapsed}s (max allowed {PAIRING_WINDOW_SECONDS}s)"
            )));
        }

        payload.verify_signature()?;
        Ok(payload)
    }

    pub fn parse_and_verify_clockless(
        json_str: &str,
        expected_challenge_nonce: &[u8; 32],
    ) -> Result<Self> {
        let payload: Self = serde_json::from_str(json_str)?;

        if payload.v != QR_PROTOCOL_VERSION {
            return Err(Error::MalformedPayload(format!(
                "Unsupported QR protocol version: {}",
                payload.v
            )));
        }

        let challenge_hex = payload.challenge_nonce_hex.as_deref().ok_or_else(|| {
            Error::MalformedPayload("Missing challenge nonce in clockless payload".into())
        })?;
        let challenge_bytes = hex_to_bytes::<32>(challenge_hex, "challenge nonce")?;
        if !constant_time_eq(&challenge_bytes, expected_challenge_nonce) {
            return Err(Error::AuthMismatch {
                expected: encode_hex(expected_challenge_nonce),
                actual: challenge_hex.to_string(),
            });
        }

        payload.verify_signature()?;
        Ok(payload)
    }

    fn verify_signature(&self) -> Result<()> {
        let pk_bytes = hex_to_bytes::<32>(&self.pk_hex, "public key")?;
        let sig_bytes = hex_to_bytes::<64>(&self.signature_hex, "signature")?;
        let transcript = self.signing_transcript();
        IdentityKeyPair::verify(&pk_bytes, &transcript, &sig_bytes)
    }
}

/// 100% Air-Gapped Data Capsule transferred completely inside a single QR code
/// without requiring any Wi-Fi, Bluetooth, cellular, or server communication.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct QrAirGappedCapsule {
    pub v: u32,
    pub capsule_type: String, // e.g. "clipboard", "text", "key"
    pub nonce_hex: String,
    pub ciphertext_hex: String,
    pub sender_pk_hex: String,
    pub blake3_tag_hex: String,
    pub signature_hex: String,
}

impl QrAirGappedCapsule {
    pub fn pack_encrypted(
        capsule_type: &str,
        data: &[u8],
        symmetric_key: &[u8; KEY_SIZE],
        sender_identity: &IdentityKeyPair,
    ) -> Result<Self> {
        let cipher = SymmetricCipher::new(symmetric_key);
        let nonce = SymmetricCipher::generate_nonce();
        let sender_pk_bytes = sender_identity.public_key_bytes();
        let aad = capsule_aead_aad(QR_PROTOCOL_VERSION, capsule_type, &sender_pk_bytes);
        let ciphertext = cipher.encrypt_with_aad(&nonce, data, &aad)?;
        let tag = hash_blake3(&ciphertext);

        let transcript = capsule_signing_transcript(
            QR_PROTOCOL_VERSION,
            capsule_type,
            &nonce,
            &ciphertext,
            &sender_pk_bytes,
            &tag,
        );
        let signature = sender_identity.sign(&transcript);

        Ok(Self {
            v: QR_PROTOCOL_VERSION,
            capsule_type: capsule_type.to_string(),
            nonce_hex: encode_hex(&nonce),
            ciphertext_hex: encode_hex(&ciphertext),
            sender_pk_hex: sender_identity.public_key_hex(),
            blake3_tag_hex: encode_hex(&tag),
            signature_hex: encode_hex(&signature),
        })
    }

    pub fn unpack_and_decrypt(&self, symmetric_key: &[u8; KEY_SIZE]) -> Result<Vec<u8>> {
        if self.v != QR_PROTOCOL_VERSION {
            return Err(Error::MalformedPayload(format!(
                "Unsupported capsule version: {}",
                self.v
            )));
        }

        let nonce_bytes = hex_to_bytes::<NONCE_SIZE>(&self.nonce_hex, "nonce")?;
        let ciphertext = hex_to_vec(&self.ciphertext_hex)?;
        let expected_tag = hex_to_bytes::<32>(&self.blake3_tag_hex, "blake3 tag")?;
        let sender_pk_bytes = hex_to_bytes::<32>(&self.sender_pk_hex, "sender public key")?;
        let sig_bytes = hex_to_bytes::<64>(&self.signature_hex, "capsule signature")?;

        // Verify BLAKE3 integrity tag before signature/decryption
        let calculated_tag = hash_blake3(&ciphertext);
        if !constant_time_eq(&calculated_tag, &expected_tag) {
            return Err(Error::Crypto(
                "Air-Gapped Capsule integrity check failed".into(),
            ));
        }

        // Verify Ed25519 authenticity over canonical capsule transcript
        let transcript = capsule_signing_transcript(
            self.v,
            &self.capsule_type,
            &nonce_bytes,
            &ciphertext,
            &sender_pk_bytes,
            &expected_tag,
        );
        IdentityKeyPair::verify(&sender_pk_bytes, &transcript, &sig_bytes)?;

        let cipher = SymmetricCipher::new(symmetric_key);
        let aad = capsule_aead_aad(self.v, &self.capsule_type, &sender_pk_bytes);
        cipher.decrypt_with_aad(&nonce_bytes, &ciphertext, &aad)
    }

    pub fn unpack_and_decrypt_from(
        &self,
        symmetric_key: &[u8; KEY_SIZE],
        expected_sender_pk: &[u8; 32],
    ) -> Result<Vec<u8>> {
        let sender_pk_bytes = hex_to_bytes::<32>(&self.sender_pk_hex, "sender public key")?;
        if !constant_time_eq(&sender_pk_bytes, expected_sender_pk) {
            return Err(Error::AuthMismatch {
                expected: encode_hex(expected_sender_pk),
                actual: self.sender_pk_hex.clone(),
            });
        }
        self.unpack_and_decrypt(symmetric_key)
    }

    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string(self).map_err(Error::Serialization)
    }
}

fn capsule_aead_aad(version: u32, capsule_type: &str, sender_pk: &[u8; 32]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(24 + 4 + 4 + capsule_type.len() + 32);
    aad.extend_from_slice(b"adsinkdns-capsule-aad-v1");
    aad.extend_from_slice(&version.to_le_bytes());
    aad.extend_from_slice(&(capsule_type.len() as u32).to_le_bytes());
    aad.extend_from_slice(capsule_type.as_bytes());
    aad.extend_from_slice(sender_pk);
    aad
}

mod hex_array {
    use serde::{Deserialize, Deserializer, Serializer};

    use super::hex_to_bytes;
    use crate::crypto::encode_hex;

    pub fn serialize<const N: usize, S>(
        bytes: &[u8; N],
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&encode_hex(bytes))
    }

    pub fn deserialize<'de, const N: usize, D>(
        deserializer: D,
    ) -> std::result::Result<[u8; N], D::Error>
    where
        D: Deserializer<'de>,
    {
        let hex_str = String::deserialize(deserializer)?;
        hex_to_bytes::<N>(&hex_str, "hex field").map_err(serde::de::Error::custom)
    }
}

#[inline]
fn is_bidi_char(c: char) -> bool {
    matches!(
        c,
        '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}' | '\u{061C}'
    )
}

#[inline]
fn is_bidi_or_control(c: char) -> bool {
    c.is_control() || is_bidi_char(c)
}

/// Strips Unicode Bidirectional (Bidi) override/isolate characters and control characters
/// from a device name, trims surrounding whitespace, and caps length at 128 characters.
pub fn sanitize_device_name(raw: &str) -> String {
    let cleaned: String = raw.chars().filter(|&c| !is_bidi_or_control(c)).collect();
    cleaned
        .trim()
        .chars()
        .take(MAX_DEVICE_NAME_CHARS)
        .collect::<String>()
        .trim_end()
        .to_string()
}

/// OWASP Anti-Quishing guard: rejects empty payloads and root-level forbidden URI schemes
/// (`http://`, `https://`, `javascript:`, `vbscript:`, `intent:`, `file://`, `tel:`, `sms:`,
/// `mailto:`, `data:`) case-insensitively on both the trimmed raw string and an ASCII
/// whitespace/control/Bidi-stripped prefix probe.
pub fn inspect_raw_uri_safety(raw: &str) -> Result<()> {
    const FORBIDDEN_SCHEMES: [&str; 10] = [
        "http://",
        "https://",
        "javascript:",
        "vbscript:",
        "intent:",
        "file://",
        "tel:",
        "sms:",
        "mailto:",
        "data:",
    ];

    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Error::MalformedPayload(
            "Config sync payload cannot be empty".into(),
        ));
    }

    let trimmed_probe: String = trimmed
        .chars()
        .take(32)
        .collect::<String>()
        .to_ascii_lowercase();
    let stripped_probe: String = raw
        .chars()
        .filter(|&c| !c.is_whitespace() && !is_bidi_or_control(c))
        .take(32)
        .collect::<String>()
        .to_ascii_lowercase();

    if stripped_probe.is_empty() {
        return Err(Error::MalformedPayload(
            "Config sync payload cannot contain only control or Bidi characters".into(),
        ));
    }

    for scheme in FORBIDDEN_SCHEMES {
        if trimmed_probe.starts_with(scheme) || stripped_probe.starts_with(scheme) {
            return Err(Error::MalformedPayload(format!(
                "Disallowed URI scheme rejected by anti-quishing guard: {scheme}"
            )));
        }
    }

    Ok(())
}

fn is_valid_dns_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_valid_dns_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > MAX_DOMAIN_BYTES || !host.is_ascii() {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if !labels.iter().all(|label| is_valid_dns_label(label)) {
        return false;
    }
    if labels.len() > 1 {
        if let Some(tld) = labels.last() {
            if tld.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
        }
    }
    true
}

fn parse_nonzero_port(port_str: &str) -> Result<u16> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::MalformedPayload(
            "URL port must be a valid decimal integer".into(),
        ));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| Error::MalformedPayload("URL port is out of range".into()))?;
    if port == 0 {
        return Err(Error::MalformedPayload("URL port cannot be 0".into()));
    }
    Ok(port)
}

/// Validates and normalizes a custom filter list URL using pure-Rust checks.
/// Requires `https://`, rejects whitespace/control/Bidi characters, userinfo (`@`),
/// backslash authority confusion (`\`), and invalid hosts or port `0`.
/// Normalizes scheme and host to lowercase while preserving path, query, and fragment.
pub fn validate_custom_filter_url(url: &str) -> Result<String> {
    if url.is_empty() || url.len() > MAX_CUSTOM_URL_BYTES {
        return Err(Error::MalformedPayload(
            "Custom filter URL must be between 1 and 2048 bytes".into(),
        ));
    }
    if url
        .chars()
        .any(|c| c.is_whitespace() || is_bidi_or_control(c))
    {
        return Err(Error::MalformedPayload(
            "Custom filter URL must not contain whitespace, control, or Bidi characters".into(),
        ));
    }

    let is_https = url
        .as_bytes()
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"https://"));
    if !is_https {
        return Err(Error::MalformedPayload(
            "Custom filter URL must use the https:// scheme".into(),
        ));
    }

    let after_scheme = &url[8..];
    let auth_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..auth_end];
    let rest = &after_scheme[auth_end..];

    if authority.is_empty() {
        return Err(Error::MalformedPayload(
            "Custom filter URL authority cannot be empty".into(),
        ));
    }
    if authority.contains('@') {
        return Err(Error::MalformedPayload(
            "Custom filter URL must not contain userinfo '@'".into(),
        ));
    }
    if authority.contains('\\') {
        return Err(Error::MalformedPayload(
            "Custom filter URL authority must not contain '\\'".into(),
        ));
    }

    let (normalized_host, port_suffix) = if let Some(after_open) = authority.strip_prefix('[') {
        let close_idx = after_open.find(']').ok_or_else(|| {
            Error::MalformedPayload("Unclosed IPv6 literal in custom filter URL".into())
        })?;
        let ipv6_str = &after_open[..close_idx];
        let ipv6: Ipv6Addr = ipv6_str.parse().map_err(|_| {
            Error::MalformedPayload("Invalid IPv6 address in custom filter URL".into())
        })?;
        let trailing = &after_open[close_idx + 1..];
        let port_suffix = if trailing.is_empty() {
            String::new()
        } else if let Some(port_str) = trailing.strip_prefix(':') {
            let port = parse_nonzero_port(port_str)?;
            format!(":{port}")
        } else {
            return Err(Error::MalformedPayload(
                "Invalid trailing characters after IPv6 host in custom filter URL".into(),
            ));
        };
        (format!("[{ipv6}]"), port_suffix)
    } else {
        let (host, port_suffix) = match authority.split_once(':') {
            Some((host_part, port_str)) => {
                if port_str.contains(':') {
                    return Err(Error::MalformedPayload(
                        "Invalid authority colon syntax in custom filter URL".into(),
                    ));
                }
                let port = parse_nonzero_port(port_str)?;
                (host_part, format!(":{port}"))
            }
            None => (authority, String::new()),
        };

        if host.parse::<Ipv4Addr>().is_err() && !is_valid_dns_hostname(host) {
            return Err(Error::MalformedPayload(
                "Custom filter URL has an invalid host".into(),
            ));
        }

        (host.to_ascii_lowercase(), port_suffix)
    };

    Ok(format!("https://{normalized_host}{port_suffix}{rest}"))
}

fn validate_custom_domain_strict(domain: &str) -> Result<()> {
    if domain.is_empty() || domain.len() > MAX_DOMAIN_BYTES {
        return Err(Error::MalformedPayload(
            "Custom domain must be between 1 and 253 bytes".into(),
        ));
    }
    if domain
        .chars()
        .any(|c| c.is_whitespace() || is_bidi_or_control(c))
        || domain.contains("://")
        || domain.contains('/')
        || domain.contains(':')
    {
        return Err(Error::MalformedPayload(
            "Custom domain contains forbidden characters".into(),
        ));
    }
    if !is_valid_dns_hostname(domain) {
        return Err(Error::MalformedPayload(format!(
            "Invalid custom domain hostname: {domain}"
        )));
    }
    Ok(())
}

fn normalize_and_validate_custom_domain(raw: &str) -> Result<String> {
    if raw.chars().any(is_bidi_or_control) {
        return Err(Error::MalformedPayload(
            "Custom domain must not contain control or Bidi characters".into(),
        ));
    }
    let normalized = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    validate_custom_domain_strict(&normalized)?;
    Ok(normalized)
}

fn validate_device_name_strict(dev_name: &str) -> Result<()> {
    if dev_name.trim().is_empty() {
        return Err(Error::MalformedPayload(
            "Device name cannot be empty".into(),
        ));
    }
    if dev_name.chars().count() > MAX_DEVICE_NAME_CHARS {
        return Err(Error::MalformedPayload(format!(
            "Device name exceeds maximum length of {MAX_DEVICE_NAME_CHARS} characters"
        )));
    }
    if dev_name.chars().any(is_bidi_or_control) {
        return Err(Error::MalformedPayload(
            "Device name contains forbidden Bidi or control characters".into(),
        ));
    }
    Ok(())
}

fn validate_rfc1918_lan_ip(raw_ip: &str) -> Result<String> {
    let ipv4: Ipv4Addr = raw_ip.parse().map_err(|_| {
        Error::MalformedPayload(format!("Invalid IPv4 address for lan_ip: {raw_ip}"))
    })?;
    if !LanRouteFilter::is_rfc1918_private(&ipv4) {
        return Err(Error::MalformedPayload(format!(
            "lan_ip must be an RFC 1918 private IPv4 address, got {ipv4}"
        )));
    }
    Ok(ipv4.to_string())
}

fn validate_lan_port(lan_port: Option<u16>) -> Result<()> {
    if lan_port == Some(0) {
        return Err(Error::MalformedPayload("lan_port cannot be 0".into()));
    }
    Ok(())
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct QrConfigSyncPayload {
    pub v: u8,
    pub dev_name: String,
    pub ts: u64,
    pub flags: u8,
    pub filter_ids: Vec<u16>,
    pub custom_filter_urls: Vec<String>,
    pub custom_domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowlist_domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan_port: Option<u16>,
    #[serde(with = "hex_array")]
    pub ed25519_pub: [u8; 32],
    #[serde(with = "hex_array")]
    pub sig: [u8; 64],
}

impl QrConfigSyncPayload {
    pub const fn pack_flags(
        dark_theme: bool,
        kill_switch: bool,
        screen_off_cutoff: bool,
        safe_search: bool,
    ) -> u8 {
        Self::pack_flags_with_settings(
            dark_theme,
            kill_switch,
            screen_off_cutoff,
            safe_search,
            true,
        )
    }

    pub const fn pack_flags_with_settings(
        dark_theme: bool,
        kill_switch: bool,
        screen_off_cutoff: bool,
        safe_search: bool,
        include_settings: bool,
    ) -> u8 {
        let mut flags = 0u8;
        if dark_theme {
            flags |= CONFIG_FLAG_DARK_THEME;
        }
        if kill_switch {
            flags |= CONFIG_FLAG_KILL_SWITCH;
        }
        if screen_off_cutoff {
            flags |= CONFIG_FLAG_SCREEN_OFF_CUTOFF;
        }
        if safe_search {
            flags |= CONFIG_FLAG_SAFE_SEARCH;
        }
        if include_settings {
            flags |= CONFIG_FLAG_INCLUDE_SETTINGS;
        }
        flags
    }

    pub const fn include_settings(&self) -> bool {
        (self.flags & CONFIG_FLAG_INCLUDE_SETTINGS) != 0
    }

    pub const fn dark_theme(&self) -> bool {
        (self.flags & CONFIG_FLAG_DARK_THEME) != 0
    }

    pub const fn kill_switch(&self) -> bool {
        (self.flags & CONFIG_FLAG_KILL_SWITCH) != 0
    }

    pub const fn screen_off_cutoff(&self) -> bool {
        (self.flags & CONFIG_FLAG_SCREEN_OFF_CUTOFF) != 0
    }

    pub const fn safe_search(&self) -> bool {
        (self.flags & CONFIG_FLAG_SAFE_SEARCH) != 0
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_signed(
        identity: &IdentityKeyPair,
        dev_name: &str,
        ts: u64,
        flags: u8,
        filter_ids: Vec<u16>,
        custom_filter_urls: Vec<String>,
        custom_domains: Vec<String>,
        lan_ip: Option<String>,
        lan_port: Option<u16>,
    ) -> Result<Self> {
        let clean_name = sanitize_device_name(dev_name);
        if clean_name.is_empty() {
            return Err(Error::MalformedPayload(
                "Device name cannot be empty after sanitization".into(),
            ));
        }

        let normalized_urls: Vec<String> = custom_filter_urls
            .iter()
            .map(|url| validate_custom_filter_url(url))
            .collect::<Result<Vec<_>>>()?;

        let normalized_domains: Vec<String> = custom_domains
            .iter()
            .map(|domain| normalize_and_validate_custom_domain(domain))
            .collect::<Result<Vec<_>>>()?;

        let validated_ip = match lan_ip {
            Some(ip) => Some(validate_rfc1918_lan_ip(&ip)?),
            None => None,
        };
        validate_lan_port(lan_port)?;

        let mut payload = Self {
            v: CONFIG_SYNC_VERSION,
            dev_name: clean_name,
            ts,
            flags,
            filter_ids,
            custom_filter_urls: normalized_urls,
            custom_domains: normalized_domains,
            allowlist_domains: Vec::new(),
            lan_ip: validated_ip,
            lan_port,
            ed25519_pub: identity.public_key_bytes(),
            sig: [0u8; 64],
        };
        let transcript = payload.signing_transcript();
        payload.sig = identity.sign(&transcript);
        Ok(payload)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_signed_now(
        identity: &IdentityKeyPair,
        dev_name: &str,
        flags: u8,
        filter_ids: Vec<u16>,
        custom_filter_urls: Vec<String>,
        custom_domains: Vec<String>,
        lan_ip: Option<String>,
        lan_port: Option<u16>,
    ) -> Result<Self> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| Error::Crypto(format!("System clock error: {e}")))?
            .as_secs();

        Self::create_signed(
            identity,
            dev_name,
            now,
            flags,
            filter_ids,
            custom_filter_urls,
            custom_domains,
            lan_ip,
            lan_port,
        )
    }

    /// Attaches normalized allowlist domains and re-signs the payload with `identity`.
    pub fn with_allowlist_domains(
        mut self,
        identity: &IdentityKeyPair,
        allowlist_domains: Vec<String>,
    ) -> Result<Self> {
        let normalized: Vec<String> = allowlist_domains
            .iter()
            .map(|domain| normalize_and_validate_custom_domain(domain))
            .collect::<Result<Vec<_>>>()?;
        self.allowlist_domains = normalized;
        let transcript = self.signing_transcript();
        self.sig = identity.sign(&transcript);
        Ok(self)
    }

    pub fn signing_transcript(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(CONFIG_SYNC_TRANSCRIPT_DOMAIN);
        buf.push(self.v);
        push_len_prefixed_str(&mut buf, &self.dev_name);
        buf.extend_from_slice(&self.ts.to_le_bytes());
        buf.push(self.flags);

        buf.extend_from_slice(&(self.filter_ids.len() as u32).to_le_bytes());
        for &id in &self.filter_ids {
            buf.extend_from_slice(&id.to_le_bytes());
        }

        buf.extend_from_slice(&(self.custom_filter_urls.len() as u32).to_le_bytes());
        for url in &self.custom_filter_urls {
            push_len_prefixed_str(&mut buf, url);
        }

        buf.extend_from_slice(&(self.custom_domains.len() as u32).to_le_bytes());
        for domain in &self.custom_domains {
            push_len_prefixed_str(&mut buf, domain);
        }

        if !self.allowlist_domains.is_empty() {
            buf.extend_from_slice(b"ALLOWLIST_V1");
            buf.extend_from_slice(&(self.allowlist_domains.len() as u32).to_le_bytes());
            for domain in &self.allowlist_domains {
                push_len_prefixed_str(&mut buf, domain);
            }
        }

        match &self.lan_ip {
            None => buf.push(0),
            Some(ip) => {
                buf.push(1);
                push_len_prefixed_str(&mut buf, ip);
            }
        }
        match self.lan_port {
            None => buf.push(0),
            Some(port) => {
                buf.push(1);
                buf.extend_from_slice(&port.to_le_bytes());
            }
        }
        buf.extend_from_slice(&self.ed25519_pub);
        buf
    }

    pub fn verify_with_time(&self, current_time: u64) -> Result<()> {
        if self.v != CONFIG_SYNC_VERSION {
            return Err(Error::MalformedPayload(format!(
                "Unsupported config sync version: {}",
                self.v
            )));
        }

        validate_device_name_strict(&self.dev_name)?;
        for url in &self.custom_filter_urls {
            let _ = validate_custom_filter_url(url)?;
        }
        for domain in &self.custom_domains {
            validate_custom_domain_strict(domain)?;
        }
        for domain in &self.allowlist_domains {
            validate_custom_domain_strict(domain)?;
        }
        if let Some(ip_str) = &self.lan_ip {
            let _ = validate_rfc1918_lan_ip(ip_str)?;
        }
        validate_lan_port(self.lan_port)?;

        let elapsed = current_time.abs_diff(self.ts);
        if elapsed > PAIRING_WINDOW_SECONDS {
            return Err(Error::TokenExpired(format!(
                "Config sync payload expired: age is {elapsed}s (max allowed {PAIRING_WINDOW_SECONDS}s)"
            )));
        }

        if self.ed25519_pub == [0u8; 32] {
            return Err(Error::Crypto(
                "Unsigned config sync payload (zero Ed25519 public key) is rejected; generate a signed AD2: QR code from the Admin device".into(),
            ));
        }

        let transcript = self.signing_transcript();
        IdentityKeyPair::verify(&self.ed25519_pub, &transcript, &self.sig)
    }

    /// Verifies a legacy v0.3.0 unsigned AD2: payload (ed25519_pub == [0; 32])
    /// strictly for one-shot unpaired import (Option C hybrid transition).
    fn verify_legacy_unauthenticated_with_time(&self, current_time: u64) -> Result<()> {
        if self.v != CONFIG_SYNC_VERSION {
            return Err(Error::MalformedPayload(format!(
                "Unsupported config sync version {}",
                self.v
            )));
        }
        validate_device_name_strict(&self.dev_name)?;
        for url in &self.custom_filter_urls {
            let _ = validate_custom_filter_url(url)?;
        }
        for domain in &self.custom_domains {
            validate_custom_domain_strict(domain)?;
        }
        for domain in &self.allowlist_domains {
            validate_custom_domain_strict(domain)?;
        }
        let elapsed = current_time.abs_diff(self.ts);
        if elapsed > PAIRING_WINDOW_SECONDS {
            return Err(Error::TokenExpired(format!(
                "Config sync payload expired: age is {elapsed}s (max allowed {PAIRING_WINDOW_SECONDS}s)"
            )));
        }
        let expected_mac = self.compute_short_mac();
        if !constant_time_eq(&self.sig[..8], &expected_mac) {
            return Err(Error::Crypto(
                "Legacy AD2 sync code BLAKE3 integrity tag mismatch".into(),
            ));
        }
        Ok(())
    }

    fn compute_short_mac(&self) -> [u8; 8] {
        let mut transcript = Vec::with_capacity(128);
        transcript.extend_from_slice(CONFIG_SHORT_MAC_DOMAIN);
        transcript.push(self.v);
        push_len_prefixed_str(&mut transcript, &self.dev_name);
        transcript.extend_from_slice(&self.ts.to_le_bytes());
        transcript.push(self.flags);
        transcript.extend_from_slice(&(self.filter_ids.len() as u32).to_le_bytes());
        for &id in &self.filter_ids {
            transcript.extend_from_slice(&id.to_le_bytes());
        }
        transcript.extend_from_slice(&(self.custom_filter_urls.len() as u32).to_le_bytes());
        for url in &self.custom_filter_urls {
            push_len_prefixed_str(&mut transcript, url);
        }
        transcript.extend_from_slice(&(self.custom_domains.len() as u32).to_le_bytes());
        for dom in &self.custom_domains {
            push_len_prefixed_str(&mut transcript, dom);
        }
        if !self.allowlist_domains.is_empty() {
            transcript.extend_from_slice(b"ALLOWLIST_V1");
            transcript.extend_from_slice(&(self.allowlist_domains.len() as u32).to_le_bytes());
            for dom in &self.allowlist_domains {
                push_len_prefixed_str(&mut transcript, dom);
            }
        }
        let digest = hash_blake3(&transcript);
        let mut mac = [0u8; 8];
        mac.copy_from_slice(&digest[..8]);
        mac
    }

    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string(self).map_err(Error::Serialization)
    }

    #[allow(dead_code)]
    pub fn to_full_sync_code(&self) -> Result<String> {
        let compact = self.encode_compact_binary()?;
        Ok(format!(
            "{CONFIG_SYNC_CODE_PREFIX}{}",
            encode_base64url_nopad(&compact)
        ))
    }

    pub fn to_sync_code(&self) -> Result<String> {
        let compact = self.encode_short_sync_binary()?;
        Ok(format!(
            "{CONFIG_SYNC_CODE_PREFIX}{}",
            encode_base64url_nopad(&compact)
        ))
    }

    /// Encodes a v0.3.1+ Ed25519-signed `AD2:` compact sync code (version 3)
    /// carrying a 16-bit catalog bitmask, optional LAN endpoint, 32-byte Ed25519
    /// public key, and 64-byte Ed25519 signature.
    pub fn to_ad2_sync_code(&self) -> Result<String> {
        let compact = self.encode_ad2_sync_binary()?;
        Ok(format!(
            "{CONFIG_SYNC_AD2_PREFIX}{}",
            encode_base64url_nopad(&compact)
        ))
    }

    fn encode_ad2_sync_binary(&self) -> Result<Vec<u8>> {
        if self.ed25519_pub == [0u8; 32] {
            return Err(Error::Crypto(
                "Cannot encode signed AD2 sync code with zero Ed25519 public key".into(),
            ));
        }
        let mut out = Vec::with_capacity(192);
        out.push(CONFIG_SYNC_AD2_MAGIC);
        out.push(3u8); // AD2 format version 3 (Ed25519-signed)
        push_u16_str(&mut out, &self.dev_name, "dev_name")?;
        out.extend_from_slice(&self.ts.to_le_bytes());
        out.push(self.flags);

        let mut catalog_mask = 0u16;
        let mut extra_ids = Vec::new();
        for &id in &self.filter_ids {
            if (1..=16).contains(&id) {
                catalog_mask |= 1u16 << (id - 1);
            } else {
                extra_ids.push(id);
            }
        }
        out.extend_from_slice(&catalog_mask.to_le_bytes());

        let has_extras = !extra_ids.is_empty()
            || !self.custom_filter_urls.is_empty()
            || !self.custom_domains.is_empty()
            || !self.allowlist_domains.is_empty();
        out.push(u8::from(has_extras));
        if has_extras {
            let extra_cnt = u8::try_from(extra_ids.len())
                .map_err(|_| Error::MalformedPayload("Too many extra filter IDs".into()))?;
            out.push(extra_cnt);
            for id in extra_ids {
                out.extend_from_slice(&id.to_le_bytes());
            }
            let url_cnt = u8::try_from(self.custom_filter_urls.len())
                .map_err(|_| Error::MalformedPayload("Too many custom filter URLs".into()))?;
            out.push(url_cnt);
            for url in &self.custom_filter_urls {
                push_u16_str(&mut out, url, "custom_filter_url")?;
            }
            let dom_cnt = u8::try_from(self.custom_domains.len())
                .map_err(|_| Error::MalformedPayload("Too many custom domains".into()))?;
            out.push(dom_cnt);
            for dom in &self.custom_domains {
                push_u16_str(&mut out, dom, "custom_domain")?;
            }
            let allow_cnt = u8::try_from(self.allowlist_domains.len())
                .map_err(|_| Error::MalformedPayload("Too many allowlist domains".into()))?;
            out.push(allow_cnt);
            for dom in &self.allowlist_domains {
                push_u16_str(&mut out, dom, "allowlist_domain")?;
            }
        }

        let ip_str = self.lan_ip.as_deref().unwrap_or("");
        push_u16_str(&mut out, ip_str, "lan_ip")?;
        out.extend_from_slice(&self.lan_port.unwrap_or(0).to_le_bytes());
        out.extend_from_slice(&self.ed25519_pub);
        out.extend_from_slice(&self.sig);
        Ok(out)
    }

    fn decode_ad2_sync_binary(bytes: &[u8]) -> Result<Self> {
        let mut reader = ByteReader::new(bytes);
        let magic = reader.read_u8()?;
        let version = reader.read_u8()?;
        if magic != CONFIG_SYNC_AD2_MAGIC || (version != 2u8 && version != 3u8) {
            return Err(Error::MalformedPayload(
                "Invalid AD2 sync code header".into(),
            ));
        }
        let dev_name = reader.read_u16_str("dev_name")?;
        let ts = if version == 3u8 {
            reader.read_u64_le()?
        } else {
            u64::from(u32::from_le_bytes(reader.read_exact_array::<4>()?))
        };
        let flags = reader.read_u8()?;
        let catalog_mask = reader.read_u16_le()?;

        let mut filter_ids = Vec::new();
        for bit in 0..16u16 {
            if (catalog_mask & (1u16 << bit)) != 0 {
                filter_ids.push(bit + 1);
            }
        }

        let has_extras = reader.read_u8()?;
        let mut custom_filter_urls = Vec::new();
        let mut custom_domains = Vec::new();
        let mut allowlist_domains = Vec::new();
        if has_extras != 0 {
            let extra_cnt = reader.read_u8()? as usize;
            for _ in 0..extra_cnt {
                filter_ids.push(reader.read_u16_le()?);
            }
            let url_cnt = reader.read_u8()? as usize;
            for _ in 0..url_cnt {
                custom_filter_urls.push(reader.read_u16_str("custom_filter_url")?);
            }
            let dom_cnt = reader.read_u8()? as usize;
            for _ in 0..dom_cnt {
                custom_domains.push(reader.read_u16_str("custom_domain")?);
            }
            let allow_cnt = reader.read_u8()? as usize;
            for _ in 0..allow_cnt {
                allowlist_domains.push(reader.read_u16_str("allowlist_domain")?);
            }
        }

        if version == 3u8 {
            let lan_ip_raw = reader.read_u16_str("lan_ip")?;
            let lan_ip = if lan_ip_raw.is_empty() {
                None
            } else {
                Some(lan_ip_raw)
            };
            let port_raw = reader.read_u16_le()?;
            let lan_port = if port_raw == 0 { None } else { Some(port_raw) };
            let ed25519_pub = reader.read_exact_array::<32>()?;
            let sig = reader.read_exact_array::<64>()?;
            if reader.remaining() != 0 {
                return Err(Error::MalformedPayload(
                    "Trailing bytes in signed AD2 sync code".into(),
                ));
            }
            return Ok(Self {
                v: CONFIG_SYNC_VERSION,
                dev_name,
                ts,
                flags,
                filter_ids,
                custom_filter_urls,
                custom_domains,
                allowlist_domains,
                lan_ip,
                lan_port,
                ed25519_pub,
                sig,
            });
        }

        let mac = reader.read_exact_array::<8>()?;
        if reader.remaining() != 0 {
            return Err(Error::MalformedPayload(
                "Trailing bytes in AD2 sync code".into(),
            ));
        }

        let mut sig = [0u8; 64];
        sig[..8].copy_from_slice(&mac);

        Ok(Self {
            v: CONFIG_SYNC_VERSION,
            dev_name,
            ts,
            flags,
            filter_ids,
            custom_filter_urls,
            custom_domains,
            allowlist_domains,
            lan_ip: None,
            lan_port: None,
            ed25519_pub: [0u8; 32],
            sig,
        })
    }

    fn encode_short_sync_binary(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(64);
        out.push(0xA2); // Short PS1 v2 magic byte
        push_u16_str(&mut out, &self.dev_name, "dev_name")?;
        let ts_u32 = u32::try_from(self.ts & 0xFFFF_FFFF).unwrap_or(0);
        out.extend_from_slice(&ts_u32.to_le_bytes());
        out.push(self.flags);

        let mut catalog_mask = 0u8;
        let mut extra_ids = Vec::new();
        for &id in &self.filter_ids {
            if (1..=7).contains(&id) {
                catalog_mask |= 1u8 << (id - 1);
            } else {
                extra_ids.push(id);
            }
        }
        if extra_ids.is_empty()
            && self.custom_filter_urls.is_empty()
            && self.custom_domains.is_empty()
            && self.allowlist_domains.is_empty()
        {
            out.push(catalog_mask);
        } else {
            out.push(catalog_mask | 0x80);
            let extra_cnt = u8::try_from(extra_ids.len())
                .map_err(|_| Error::MalformedPayload("Too many extra filter IDs".into()))?;
            out.push(extra_cnt);
            for id in extra_ids {
                out.extend_from_slice(&id.to_le_bytes());
            }
            let url_cnt = u8::try_from(self.custom_filter_urls.len())
                .map_err(|_| Error::MalformedPayload("Too many custom filter URLs".into()))?;
            out.push(url_cnt);
            for url in &self.custom_filter_urls {
                push_u16_str(&mut out, url, "custom_filter_url")?;
            }
            let dom_cnt = u8::try_from(self.custom_domains.len())
                .map_err(|_| Error::MalformedPayload("Too many custom domains".into()))?;
            out.push(dom_cnt);
            for dom in &self.custom_domains {
                push_u16_str(&mut out, dom, "custom_domain")?;
            }
            if !self.allowlist_domains.is_empty() {
                let allow_cnt = u8::try_from(self.allowlist_domains.len())
                    .map_err(|_| Error::MalformedPayload("Too many allowlist domains".into()))?;
                out.push(allow_cnt);
                for allow in &self.allowlist_domains {
                    push_u16_str(&mut out, allow, "allowlist_domain")?;
                }
            }
        }

        let mac = self.compute_short_mac();
        out.extend_from_slice(&mac);
        Ok(out)
    }

    #[allow(dead_code)]
    fn decode_short_sync_binary(bytes: &[u8]) -> Result<Self> {
        let mut reader = ByteReader::new(bytes);
        let magic = reader.read_u8()?;
        if magic != 0xA2 {
            return Err(Error::MalformedPayload(
                "Invalid short PS1 magic byte".into(),
            ));
        }
        let dev_name = reader.read_u16_str("dev_name")?;
        let ts_bytes = reader.read_exact_array::<4>()?;
        let ts = u64::from(u32::from_le_bytes(ts_bytes));
        let flags = reader.read_u8()?;
        let catalog_mask = reader.read_u8()?;

        let mut filter_ids = Vec::new();
        for bit in 0..7u16 {
            if (catalog_mask & (1u8 << bit)) != 0 {
                filter_ids.push(bit + 1);
            }
        }

        let mut custom_filter_urls = Vec::new();
        let mut custom_domains = Vec::new();
        let mut allowlist_domains = Vec::new();
        if (catalog_mask & 0x80) != 0 {
            let extra_cnt = reader.read_u8()? as usize;
            for _ in 0..extra_cnt {
                filter_ids.push(reader.read_u16_le()?);
            }
            let url_cnt = reader.read_u8()? as usize;
            for _ in 0..url_cnt {
                custom_filter_urls.push(reader.read_u16_str("custom_filter_url")?);
            }
            let dom_cnt = reader.read_u8()? as usize;
            for _ in 0..dom_cnt {
                custom_domains.push(reader.read_u16_str("custom_domain")?);
            }
            if reader.remaining() > 8 {
                let allow_cnt = reader.read_u8()? as usize;
                for _ in 0..allow_cnt {
                    allowlist_domains.push(reader.read_u16_str("allowlist_domain")?);
                }
            }
        }

        let mac = reader.read_exact_array::<8>()?;
        if reader.remaining() != 0 {
            return Err(Error::MalformedPayload(
                "Trailing bytes in short PS1 sync code".into(),
            ));
        }

        let mut sig = [0u8; 64];
        sig[..8].copy_from_slice(&mac);

        Ok(Self {
            v: CONFIG_SYNC_VERSION,
            dev_name,
            ts,
            flags,
            filter_ids,
            custom_filter_urls,
            custom_domains,
            allowlist_domains,
            lan_ip: None,
            lan_port: None,
            ed25519_pub: [0u8; 32],
            sig,
        })
    }

    pub fn from_raw_and_verify(raw: &str, current_time: u64) -> Result<Self> {
        let (payload, is_legacy_unsigned) =
            Self::from_raw_and_verify_with_legacy_ad2(raw, current_time, false)?;
        if is_legacy_unsigned {
            return Err(Error::Crypto(
                "Unsigned legacy AD2: sync code rejected; generate a signed AD2: QR code from the Admin device".into(),
            ));
        }
        Ok(payload)
    }

    /// Parses and verifies a sync payload. When `allow_legacy_unsigned_ad2` is true
    /// (strictly for unpaired one-shot manual import under Option C), legacy v0.3.0
    /// AD2 v2 payloads are decoded and flagged with `is_legacy_unsigned = true`.
    /// Retired `PS1:` codes are always rejected.
    pub fn from_raw_and_verify_with_legacy_ad2(
        raw: &str,
        current_time: u64,
        allow_legacy_unsigned_ad2: bool,
    ) -> Result<(Self, bool)> {
        inspect_raw_uri_safety(raw)?;

        let trimmed = raw.trim();
        if trimmed.len() > MAX_SYNC_RAW_BYTES {
            return Err(Error::MalformedPayload(
                "Config sync payload exceeds maximum allowed size".into(),
            ));
        }

        if trimmed.starts_with(CONFIG_SYNC_CODE_PREFIX) {
            return Err(Error::MalformedPayload(
                "Legacy PS1: sync code format is retired; generate a signed AD2: QR code from the Admin device".into(),
            ));
        }

        let payload = if let Some(encoded) = trimmed.strip_prefix(CONFIG_SYNC_AD2_PREFIX) {
            if encoded.is_empty() {
                return Err(Error::MalformedPayload(
                    "Empty AD2 config sync code payload".into(),
                ));
            }
            let binary = decode_base64url_nopad(encoded)?;
            Self::decode_ad2_sync_binary(&binary)?
        } else {
            let json_payload: Self = serde_json::from_str(trimmed)?;
            if json_payload.ed25519_pub == [0u8; 32] {
                return Err(Error::Crypto(
                    "JSON config sync payload must include a non-zero Ed25519 public key".into(),
                ));
            }
            json_payload
        };

        if payload.ed25519_pub == [0u8; 32] {
            if !allow_legacy_unsigned_ad2 {
                return Err(Error::Crypto(
                    "Unsigned legacy AD2: sync code rejected; generate a signed AD2: QR code from the Admin device".into(),
                ));
            }
            payload.verify_legacy_unauthenticated_with_time(current_time)?;
            return Ok((payload, true));
        }

        payload.verify_with_time(current_time)?;
        Ok((payload, false))
    }

    fn encode_compact_binary(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(192);
        out.push(self.v);
        push_u16_str(&mut out, &self.dev_name, "dev_name")?;
        out.extend_from_slice(&self.ts.to_le_bytes());
        out.push(self.flags);

        let filter_count = u16::try_from(self.filter_ids.len())
            .map_err(|_| Error::MalformedPayload("filter_ids count exceeds u16::MAX".into()))?;
        out.extend_from_slice(&filter_count.to_le_bytes());
        for &id in &self.filter_ids {
            out.extend_from_slice(&id.to_le_bytes());
        }

        let url_count = u16::try_from(self.custom_filter_urls.len()).map_err(|_| {
            Error::MalformedPayload("custom_filter_urls count exceeds u16::MAX".into())
        })?;
        out.extend_from_slice(&url_count.to_le_bytes());
        for url in &self.custom_filter_urls {
            push_u16_str(&mut out, url, "custom_filter_url")?;
        }

        let domain_count = u16::try_from(self.custom_domains.len())
            .map_err(|_| Error::MalformedPayload("custom_domains count exceeds u16::MAX".into()))?;
        out.extend_from_slice(&domain_count.to_le_bytes());
        for domain in &self.custom_domains {
            push_u16_str(&mut out, domain, "custom_domain")?;
        }

        let mut lan_mask = 0u8;
        if self.lan_ip.is_some() {
            lan_mask |= 0x01;
        }
        if self.lan_port.is_some() {
            lan_mask |= 0x02;
        }
        if !self.allowlist_domains.is_empty() {
            lan_mask |= 0x04;
        }
        out.push(lan_mask);
        if let Some(ip) = &self.lan_ip {
            push_u16_str(&mut out, ip, "lan_ip")?;
        }
        if let Some(port) = self.lan_port {
            out.extend_from_slice(&port.to_le_bytes());
        }
        if !self.allowlist_domains.is_empty() {
            let allow_count = u16::try_from(self.allowlist_domains.len()).map_err(|_| {
                Error::MalformedPayload("allowlist_domains count exceeds u16::MAX".into())
            })?;
            out.extend_from_slice(&allow_count.to_le_bytes());
            for domain in &self.allowlist_domains {
                push_u16_str(&mut out, domain, "allowlist_domain")?;
            }
        }

        out.extend_from_slice(&self.ed25519_pub);
        out.extend_from_slice(&self.sig);

        if out.len() > MAX_SYNC_RAW_BYTES {
            return Err(Error::MalformedPayload(
                "Encoded config sync binary exceeds maximum allowed size".into(),
            ));
        }
        Ok(out)
    }

    #[allow(dead_code)]
    fn decode_compact_binary(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_SYNC_RAW_BYTES {
            return Err(Error::MalformedPayload(
                "Config sync binary exceeds maximum allowed size".into(),
            ));
        }

        let mut reader = ByteReader::new(bytes);
        let v = reader.read_u8()?;
        let dev_name = reader.read_u16_str("dev_name")?;
        let ts = reader.read_u64_le()?;
        let flags = reader.read_u8()?;

        let filter_count = reader.read_u16_le()? as usize;
        if filter_count * 2 > reader.remaining() {
            return Err(Error::MalformedPayload(
                "Truncated filter_ids array in PS1 payload".into(),
            ));
        }
        let mut filter_ids = Vec::with_capacity(filter_count);
        for _ in 0..filter_count {
            filter_ids.push(reader.read_u16_le()?);
        }

        let url_count = reader.read_u16_le()? as usize;
        if url_count * 2 > reader.remaining() {
            return Err(Error::MalformedPayload(
                "Truncated custom_filter_urls array in PS1 payload".into(),
            ));
        }
        let mut custom_filter_urls = Vec::with_capacity(url_count);
        for _ in 0..url_count {
            custom_filter_urls.push(reader.read_u16_str("custom_filter_url")?);
        }

        let domain_count = reader.read_u16_le()? as usize;
        if domain_count * 2 > reader.remaining() {
            return Err(Error::MalformedPayload(
                "Truncated custom_domains array in PS1 payload".into(),
            ));
        }
        let mut custom_domains = Vec::with_capacity(domain_count);
        for _ in 0..domain_count {
            custom_domains.push(reader.read_u16_str("custom_domain")?);
        }

        let lan_mask = reader.read_u8()?;
        if (lan_mask & !0x07) != 0 {
            return Err(Error::MalformedPayload(
                "Invalid LAN presence mask in PS1 payload".into(),
            ));
        }
        let lan_ip = if (lan_mask & 0x01) != 0 {
            Some(reader.read_u16_str("lan_ip")?)
        } else {
            None
        };
        let lan_port = if (lan_mask & 0x02) != 0 {
            Some(reader.read_u16_le()?)
        } else {
            None
        };
        let allowlist_domains = if (lan_mask & 0x04) != 0 {
            let allow_count = reader.read_u16_le()? as usize;
            if allow_count * 2 > reader.remaining() {
                return Err(Error::MalformedPayload(
                    "Truncated allowlist_domains array in PS1 payload".into(),
                ));
            }
            let mut allow = Vec::with_capacity(allow_count);
            for _ in 0..allow_count {
                allow.push(reader.read_u16_str("allowlist_domain")?);
            }
            allow
        } else {
            Vec::new()
        };

        let ed25519_pub = reader.read_exact_array::<32>()?;
        let sig = reader.read_exact_array::<64>()?;

        if reader.remaining() != 0 {
            return Err(Error::MalformedPayload(
                "Trailing unread bytes in PS1 payload".into(),
            ));
        }

        Ok(Self {
            v,
            dev_name,
            ts,
            flags,
            filter_ids,
            custom_filter_urls,
            custom_domains,
            allowlist_domains,
            lan_ip,
            lan_port,
            ed25519_pub,
            sig,
        })
    }
}

/// Generates a monochrome QR module matrix `(width, modules)` using error correction level M.
pub fn qr_matrix_from_text(data: &str) -> Result<(usize, Vec<bool>)> {
    if data.is_empty() {
        return Err(Error::MalformedPayload(
            "QR matrix input data cannot be empty".into(),
        ));
    }
    let code = QrCode::with_error_correction_level(data.as_bytes(), EcLevel::M)
        .map_err(|e| Error::MalformedPayload(format!("Failed to generate QR code matrix: {e}")))?;
    let width = code.width();
    let modules = code
        .into_colors()
        .into_iter()
        .map(|color| color == Color::Dark)
        .collect();
    Ok((width, modules))
}

fn push_u16_str(buf: &mut Vec<u8>, s: &str, label: &str) -> Result<()> {
    let len = u16::try_from(s.len())
        .map_err(|_| Error::MalformedPayload(format!("{label} length exceeds u16::MAX")))?;
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
    Ok(())
}

struct ByteReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> ByteReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| Error::MalformedPayload("Integer overflow in PS1 reader".into()))?;
        if end > self.data.len() {
            return Err(Error::MalformedPayload(
                "Unexpected end of PS1 binary payload".into(),
            ));
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8> {
        let s = self.read_slice(1)?;
        Ok(s[0])
    }

    fn read_u16_le(&mut self) -> Result<u16> {
        let s = self.read_slice(2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }

    fn read_u64_le(&mut self) -> Result<u64> {
        let s = self.read_slice(8)?;
        Ok(u64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    fn read_exact_array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let s = self.read_slice(N)?;
        let mut arr = [0u8; N];
        arr.copy_from_slice(s);
        Ok(arr)
    }

    fn read_u16_str(&mut self, label: &str) -> Result<String> {
        let len = self.read_u16_le()? as usize;
        let bytes = self.read_slice(len)?;
        let text = std::str::from_utf8(bytes)
            .map_err(|e| Error::MalformedPayload(format!("Invalid UTF-8 in {label}: {e}")))?;
        Ok(text.to_string())
    }
}

const B64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn encode_base64url_nopad(input: &[u8]) -> String {
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(B64URL_ALPHABET[((n >> 18) & 0x3F) as usize] as char);
        out.push(B64URL_ALPHABET[((n >> 12) & 0x3F) as usize] as char);
        out.push(B64URL_ALPHABET[((n >> 6) & 0x3F) as usize] as char);
        out.push(B64URL_ALPHABET[(n & 0x3F) as usize] as char);
        i += 3;
    }
    match input.len() - i {
        1 => {
            let n = (input[i] as u32) << 16;
            out.push(B64URL_ALPHABET[((n >> 18) & 0x3F) as usize] as char);
            out.push(B64URL_ALPHABET[((n >> 12) & 0x3F) as usize] as char);
        }
        2 => {
            let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
            out.push(B64URL_ALPHABET[((n >> 18) & 0x3F) as usize] as char);
            out.push(B64URL_ALPHABET[((n >> 12) & 0x3F) as usize] as char);
            out.push(B64URL_ALPHABET[((n >> 6) & 0x3F) as usize] as char);
        }
        _ => {}
    }
    out
}

fn base64url_val(b: u8) -> Option<u32> {
    match b {
        b'A'..=b'Z' => Some((b - b'A') as u32),
        b'a'..=b'z' => Some((b - b'a' + 26) as u32),
        b'0'..=b'9' => Some((b - b'0' + 52) as u32),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

fn decode_base64url_nopad(input: &str) -> Result<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || bytes.len() % 4 == 1 {
        return Err(Error::MalformedPayload(
            "Invalid PS1 base64url sync code length".into(),
        ));
    }
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let mut i = 0;
    while i + 4 <= bytes.len() {
        let a = base64url_val(bytes[i])
            .ok_or_else(|| Error::MalformedPayload("Invalid character in PS1 sync code".into()))?;
        let b = base64url_val(bytes[i + 1])
            .ok_or_else(|| Error::MalformedPayload("Invalid character in PS1 sync code".into()))?;
        let c = base64url_val(bytes[i + 2])
            .ok_or_else(|| Error::MalformedPayload("Invalid character in PS1 sync code".into()))?;
        let d = base64url_val(bytes[i + 3])
            .ok_or_else(|| Error::MalformedPayload("Invalid character in PS1 sync code".into()))?;
        let n = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((n >> 16) & 0xFF) as u8);
        out.push(((n >> 8) & 0xFF) as u8);
        out.push((n & 0xFF) as u8);
        i += 4;
    }
    match bytes.len() - i {
        2 => {
            let a = base64url_val(bytes[i]).ok_or_else(|| {
                Error::MalformedPayload("Invalid character in PS1 sync code".into())
            })?;
            let b = base64url_val(bytes[i + 1]).ok_or_else(|| {
                Error::MalformedPayload("Invalid character in PS1 sync code".into())
            })?;
            if (b & 0x0F) != 0 {
                return Err(Error::MalformedPayload(
                    "Non-canonical trailing bits in PS1 base64url payload".into(),
                ));
            }
            let n = (a << 18) | (b << 12);
            out.push(((n >> 16) & 0xFF) as u8);
        }
        3 => {
            let a = base64url_val(bytes[i]).ok_or_else(|| {
                Error::MalformedPayload("Invalid character in PS1 sync code".into())
            })?;
            let b = base64url_val(bytes[i + 1]).ok_or_else(|| {
                Error::MalformedPayload("Invalid character in PS1 sync code".into())
            })?;
            let c = base64url_val(bytes[i + 2]).ok_or_else(|| {
                Error::MalformedPayload("Invalid character in PS1 sync code".into())
            })?;
            if (c & 0x03) != 0 {
                return Err(Error::MalformedPayload(
                    "Non-canonical trailing bits in PS1 base64url payload".into(),
                ));
            }
            let n = (a << 18) | (b << 12) | (c << 6);
            out.push(((n >> 16) & 0xFF) as u8);
            out.push(((n >> 8) & 0xFF) as u8);
        }
        _ => {}
    }
    Ok(out)
}

fn push_len_prefixed_str(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u32).to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn capsule_signing_transcript(
    v: u32,
    capsule_type: &str,
    nonce: &[u8; NONCE_SIZE],
    ciphertext: &[u8],
    sender_pk: &[u8; 32],
    blake3_tag: &[u8; 32],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(128 + capsule_type.len() + ciphertext.len());
    buf.extend_from_slice(CAPSULE_TRANSCRIPT_DOMAIN);
    buf.extend_from_slice(&v.to_le_bytes());
    push_len_prefixed_str(&mut buf, capsule_type);
    buf.extend_from_slice(nonce);
    buf.extend_from_slice(&(ciphertext.len() as u32).to_le_bytes());
    buf.extend_from_slice(ciphertext);
    buf.extend_from_slice(sender_pk);
    buf.extend_from_slice(blake3_tag);
    buf
}

pub(crate) fn hex_to_bytes<const N: usize>(hex_str: &str, label: &str) -> Result<[u8; N]> {
    if !hex_str.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::MalformedPayload(format!(
            "Non-hex character in {label} hex string"
        )));
    }
    let expected_chars = N * 2;
    if hex_str.len() != expected_chars {
        return Err(Error::MalformedPayload(format!(
            "{label} hex string must be exactly {expected_chars} characters"
        )));
    }
    let bytes: Vec<u8> = (0..N)
        .map(|idx| {
            let byte_str = &hex_str[idx * 2..idx * 2 + 2];
            u8::from_str_radix(byte_str, 16).map_err(|e| {
                Error::MalformedPayload(format!("Invalid hex character in {label}: {e}"))
            })
        })
        .collect::<Result<Vec<u8>>>()?;
    bytes.try_into().map_err(|_| {
        Error::MalformedPayload(format!(
            "{label} hex string must be exactly {expected_chars} characters"
        ))
    })
}

fn hex_to_vec(hex_str: &str) -> Result<Vec<u8>> {
    if !hex_str.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::MalformedPayload(
            "Non-hex character in hex payload".into(),
        ));
    }
    if !hex_str.len().is_multiple_of(2) {
        return Err(Error::MalformedPayload(
            "Hex string length must be even".into(),
        ));
    }
    let mut bytes = Vec::with_capacity(hex_str.len() / 2);
    for i in 0..(hex_str.len() / 2) {
        let byte_str = &hex_str[i * 2..i * 2 + 2];
        let byte = u8::from_str_radix(byte_str, 16).map_err(|e| {
            Error::MalformedPayload(format!("Invalid hex character in payload: {e}"))
        })?;
        bytes.push(byte);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ut_pair_01_02_valid_recent_qr_payload_and_adhoc() {
        let identity = IdentityKeyPair::generate();
        let adhoc = AdhocNetworkInfo {
            ssid: "ADSINKDNS-DIRECT-8472".into(),
            psk: "secure-random-adhoc-key-99".into(),
            channel: 6,
        };

        let payload = QrPairingPayload::create(
            "dev_win_01".into(),
            "Windows Workstation".into(),
            "192.168.49.1".into(),
            42424,
            &identity,
            Some(adhoc.clone()),
        )
        .expect("invariant: payload creation succeeds");

        let json = payload
            .to_json()
            .expect("invariant: serialization succeeds");
        let recent_now = payload.timestamp + 10;

        let verified = QrPairingPayload::parse_and_verify(&json, recent_now)
            .expect("invariant: verification succeeds at t=10s");
        assert_eq!(verified.adhoc, Some(adhoc));
        assert_eq!(verified.dev_name, "Windows Workstation");
    }

    #[test]
    fn test_ut_pair_03_reject_expired_qr_payload_at_181s() {
        let identity = IdentityKeyPair::generate();
        let payload = QrPairingPayload::create(
            "dev_win_01".into(),
            "Windows Workstation".into(),
            "192.168.1.10".into(),
            42424,
            &identity,
            None,
        )
        .expect("create");
        let json = payload.to_json().expect("json");

        let err = QrPairingPayload::parse_and_verify(&json, payload.timestamp + 181)
            .expect_err("payload older than 180s must be rejected");
        assert!(matches!(err, Error::TokenExpired(_)));
    }

    #[test]
    fn test_ut_pair_04_reject_tampered_qr_payload_fields() {
        let identity = IdentityKeyPair::generate();
        let adhoc = AdhocNetworkInfo {
            ssid: "PRIV-SSID".into(),
            psk: "PRIV-PSK-123".into(),
            channel: 11,
        };
        let payload = QrPairingPayload::create(
            "dev_a".into(),
            "Studio PC".into(),
            "192.168.1.10".into(),
            42424,
            &identity,
            Some(adhoc),
        )
        .expect("create");
        let now = payload.timestamp;

        // Tamper IP
        let mut bad_ip = payload.clone();
        bad_ip.ip = "192.168.1.99".into();
        assert!(matches!(
            QrPairingPayload::parse_and_verify(&bad_ip.to_json().expect("json"), now),
            Err(Error::Crypto(_))
        ));

        // Tamper dev_name
        let mut bad_name = payload.clone();
        bad_name.dev_name = "Evil PC".into();
        assert!(matches!(
            QrPairingPayload::parse_and_verify(&bad_name.to_json().expect("json"), now),
            Err(Error::Crypto(_))
        ));

        // Tamper adhoc SSID/PSK/channel
        let mut bad_adhoc = payload;
        bad_adhoc.adhoc = Some(AdhocNetworkInfo {
            ssid: "EVIL-SSID".into(),
            psk: "PRIV-PSK-123".into(),
            channel: 11,
        });
        assert!(matches!(
            QrPairingPayload::parse_and_verify(&bad_adhoc.to_json().expect("json"), now),
            Err(Error::Crypto(_))
        ));
    }

    #[test]
    fn test_ut_pair_05_reject_unsupported_protocol_version_and_non_ascii_hex() {
        let identity = IdentityKeyPair::generate();
        let mut payload = QrPairingPayload::create(
            "dev_a".into(),
            "Studio PC".into(),
            "192.168.1.10".into(),
            42424,
            &identity,
            None,
        )
        .expect("create");
        let now = payload.timestamp;

        payload.v = 99;
        let err = QrPairingPayload::parse_and_verify(&payload.to_json().expect("json"), now)
            .expect_err("version 99 must be rejected");
        assert!(matches!(err, Error::MalformedPayload(_)));

        // Multi-byte UTF-8 string of byte length 64 must not panic on slicing
        payload.v = QR_PROTOCOL_VERSION;
        payload.pk_hex = "é".repeat(32); // 64 bytes, non-ASCII
        let non_ascii_err =
            QrPairingPayload::parse_and_verify(&payload.to_json().expect("json"), now)
                .expect_err("non-ASCII hex must return MalformedPayload without panic");
        assert!(matches!(non_ascii_err, Error::MalformedPayload(_)));
    }

    #[test]
    fn test_air_gapped_capsule_zero_network_and_authenticity() {
        let sender = IdentityKeyPair::generate();
        let impostor = IdentityKeyPair::generate();
        let shared_key = crate::crypto::hash_blake3(b"test-air-gapped-capsule-key");
        let secret_text = b"Secret confidential token transferred 100% offline via QR code";

        let capsule =
            QrAirGappedCapsule::pack_encrypted("clipboard", secret_text, &shared_key, &sender)
                .expect("capsule pack succeeds");

        let json_capsule = capsule.to_json().expect("json serialization succeeds");
        assert!(json_capsule.contains("clipboard"));

        let restored_capsule: QrAirGappedCapsule =
            serde_json::from_str(&json_capsule).expect("json deserialize");
        let decrypted = restored_capsule
            .unpack_and_decrypt_from(&shared_key, &sender.public_key_bytes())
            .expect("decryption succeeds");
        assert_eq!(&decrypted[..], secret_text);

        // Wrong expected sender -> AuthMismatch
        let wrong_sender_err = restored_capsule
            .unpack_and_decrypt_from(&shared_key, &impostor.public_key_bytes())
            .expect_err("wrong expected sender must fail");
        assert!(matches!(wrong_sender_err, Error::AuthMismatch { .. }));

        // Forged sender_pk_hex without re-signing -> Crypto failure
        let mut forged_sender = restored_capsule.clone();
        forged_sender.sender_pk_hex = impostor.public_key_hex();
        assert!(matches!(
            forged_sender.unpack_and_decrypt(&shared_key),
            Err(Error::Crypto(_))
        ));

        // Tampered capsule_type -> Crypto failure
        let mut tampered_type = restored_capsule;
        tampered_type.capsule_type = "key".into();
        assert!(matches!(
            tampered_type.unpack_and_decrypt(&shared_key),
            Err(Error::Crypto(_))
        ));

        // Stripping signature_hex from JSON must fail deserialization (no serde(default))
        let mut json_val: serde_json::Value =
            serde_json::from_str(&json_capsule).expect("parse json");
        json_val
            .as_object_mut()
            .expect("obj")
            .remove("signature_hex");
        assert!(serde_json::from_value::<QrAirGappedCapsule>(json_val).is_err());
    }

    #[test]
    fn test_reject_plus_sign_non_hex_malleability() {
        let sender = (0u8..=255)
            .map(|b| {
                let seed = crate::crypto::hash_blake3(&[b'p', b'l', b'u', b's', b]);
                IdentityKeyPair::from_bytes(&seed)
            })
            .find(|id| id.public_key_bytes()[0] < 0x10)
            .expect("invariant: deterministic key with leading 0 nibble exists");
        assert!(sender.public_key_hex().starts_with('0'));

        let shared_key = crate::crypto::hash_blake3(b"test-plus-sign-malleability-key");
        let capsule = QrAirGappedCapsule::pack_encrypted("text", b"secret", &shared_key, &sender)
            .expect("capsule pack succeeds");

        // Replace leading '0' in sender_pk_hex with '+' (e.g. "+a...")
        let mut plus_pk_capsule = capsule.clone();
        plus_pk_capsule.sender_pk_hex = format!("+{}", &capsule.sender_pk_hex[1..]);
        assert!(matches!(
            plus_pk_capsule.unpack_and_decrypt(&shared_key),
            Err(Error::MalformedPayload(_))
        ));
        assert!(matches!(
            plus_pk_capsule.unpack_and_decrypt_from(&shared_key, &sender.public_key_bytes()),
            Err(Error::MalformedPayload(_))
        ));

        // Replace leading byte of ciphertext_hex with "+a" (exercises hex_to_vec)
        let mut plus_ct_capsule = capsule;
        plus_ct_capsule.ciphertext_hex = format!("+a{}", &plus_ct_capsule.ciphertext_hex[2..]);
        assert!(matches!(
            plus_ct_capsule.unpack_and_decrypt(&shared_key),
            Err(Error::MalformedPayload(_))
        ));

        // Deterministic QrPairingPayload whose signature_hex starts with '0'
        let payload = (1_700_000_000u64..1_700_000_256u64)
            .map(|ts| {
                QrPairingPayload::build_signed(
                    "dev_plus".into(),
                    "Plus Test".into(),
                    "192.168.1.50".into(),
                    42424,
                    ts,
                    &sender,
                    None,
                    None,
                )
                .expect("build_signed")
            })
            .find(|p| p.signature_hex.starts_with('0'))
            .expect("invariant: deterministic payload with leading 0 signature nibble exists");

        let mut plus_sig_payload = payload.clone();
        plus_sig_payload.signature_hex = format!("+{}", &payload.signature_hex[1..]);
        let plus_sig_json = plus_sig_payload.to_json().expect("json");
        assert!(matches!(
            QrPairingPayload::parse_and_verify(&plus_sig_json, payload.timestamp),
            Err(Error::MalformedPayload(_))
        ));

        // Direct strict hex parser checks
        assert!(matches!(
            hex_to_bytes::<2>("+a0f", "test"),
            Err(Error::MalformedPayload(_))
        ));
        assert!(matches!(
            hex_to_vec("+a0f"),
            Err(Error::MalformedPayload(_))
        ));
    }

    #[test]
    fn test_config_sync_ps1_roundtrip_anti_quishing_and_rfc1918() {
        let identity = IdentityKeyPair::generate();
        let ts = 1_700_000_000u64;
        let flags = QrConfigSyncPayload::pack_flags(true, true, false, true);

        let payload = QrConfigSyncPayload::create_signed(
            &identity,
            "Desktop\u{202E}-PC",
            ts,
            flags,
            vec![1, 2, 3, 4],
            vec!["https://adaway.org/hosts.txt".to_string()],
            vec!["telemetry.custom-app.io".to_string()],
            Some("192.168.1.42".to_string()),
            Some(42424),
        )
        .expect("create signed config sync payload");

        assert_eq!(payload.dev_name, "Desktop-PC");
        assert!(payload.dark_theme());
        assert!(payload.kill_switch());
        assert!(!payload.screen_off_cutoff());
        assert!(payload.safe_search());

        // Retired PS1: format must be rejected (RC-02 PS1 sunset)
        let legacy_ps1 = payload.to_sync_code().expect("encode legacy PS1");
        assert!(legacy_ps1.starts_with("PS1:"));
        assert!(QrConfigSyncPayload::from_raw_and_verify(&legacy_ps1, ts + 30).is_err());

        let full_legacy_ps1 = payload.to_full_sync_code().expect("encode full legacy PS1");
        assert!(QrConfigSyncPayload::from_raw_and_verify(&full_legacy_ps1, ts + 30).is_err());

        // Signed AD2: v3 roundtrip preserves Ed25519 key, signature, and all fields
        let ad2_code = payload.to_ad2_sync_code().expect("encode signed AD2");
        assert!(ad2_code.starts_with(CONFIG_SYNC_AD2_PREFIX));
        let decoded_ad2 = QrConfigSyncPayload::from_raw_and_verify(&ad2_code, ts + 30)
            .expect("verify signed AD2");
        assert_eq!(decoded_ad2, payload);

        let json_str = payload.to_json().expect("encode JSON");
        let decoded_json =
            QrConfigSyncPayload::from_raw_and_verify(&json_str, ts + 180).expect("verify JSON");
        assert_eq!(decoded_json, payload);

        // Expired after 180s
        assert!(matches!(
            QrConfigSyncPayload::from_raw_and_verify(&ad2_code, ts + 181),
            Err(Error::TokenExpired(_))
        ));

        // Anti-quishing URI scheme rejections
        for forbidden in [
            "http://evil.example/phish",
            "https://evil.example/phish",
            "javascript:alert(1)",
            "intent://scan/#Intent",
            "file:///etc/passwd",
            "tel:+123456",
            "sms:+123456",
            "mailto:user@example.com",
            "data:text/html,<h1>phish</h1>",
            "  \u{202E}https://evil.example",
        ] {
            assert!(
                inspect_raw_uri_safety(forbidden).is_err(),
                "must reject {forbidden}"
            );
            assert!(QrConfigSyncPayload::from_raw_and_verify(forbidden, ts).is_err());
        }

        // Public non-RFC1918 lan_ip must be rejected
        let bad_ip = QrConfigSyncPayload::create_signed(
            &identity,
            "Desktop-PC",
            ts,
            flags,
            vec![1],
            vec![],
            vec![],
            Some("8.8.8.8".to_string()),
            Some(42424),
        );
        assert!(bad_ip.is_err());
    }

    #[test]
    fn test_ps1_sync_payload_flags_and_roundtrip_baseline_contract() {
        let identity = IdentityKeyPair::generate();
        let ts = 1_750_000_000u64;

        let flags_with_settings =
            QrConfigSyncPayload::pack_flags_with_settings(true, true, false, true, true);
        let payload = QrConfigSyncPayload::create_signed(
            &identity,
            "Admin-Desktop",
            ts,
            flags_with_settings,
            vec![1, 2, 3, 4],
            vec!["https://example.org/hosts.txt".to_string()],
            vec!["ads.custom.example".to_string()],
            Some("192.168.1.42".to_string()),
            Some(15354),
        )
        .expect("create signed PS1 payload");

        // Signed AD2: v3 replaces retired PS1:
        let code = payload.to_ad2_sync_code().expect("encode signed AD2");
        assert!(code.starts_with(CONFIG_SYNC_AD2_PREFIX));

        let decoded =
            QrConfigSyncPayload::from_raw_and_verify(&code, ts + 30).expect("verify signed AD2");
        assert_eq!(decoded.dev_name, "Admin-Desktop");
        assert_eq!(decoded.filter_ids, vec![1, 2, 3, 4]);
        assert!(decoded.include_settings());
        assert!(decoded.dark_theme());
        assert!(decoded.kill_switch());
        assert!(!decoded.screen_off_cutoff());
        assert!(decoded.safe_search());

        let flags_filters_only =
            QrConfigSyncPayload::pack_flags_with_settings(false, false, false, false, false);
        let payload_no_settings = QrConfigSyncPayload::create_signed(
            &identity,
            "Admin-Desktop",
            ts,
            flags_filters_only,
            vec![2, 3],
            vec![],
            vec![],
            None,
            None,
        )
        .expect("create filters-only AD2");
        let code_no_settings = payload_no_settings
            .to_ad2_sync_code()
            .expect("encode filters-only signed AD2");
        let decoded_no_settings =
            QrConfigSyncPayload::from_raw_and_verify(&code_no_settings, ts + 10)
                .expect("verify filters-only signed AD2");
        assert!(!decoded_no_settings.include_settings());
        assert_eq!(decoded_no_settings.filter_ids, vec![2, 3]);
    }
}
