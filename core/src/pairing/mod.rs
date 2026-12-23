pub mod qr;
pub mod qr_decode;
pub mod sas;

pub use qr::{
    inspect_raw_uri_safety, qr_matrix_from_text, sanitize_device_name, validate_custom_filter_url,
    AdhocNetworkInfo, QrAirGappedCapsule, QrConfigSyncPayload, QrPairingPayload,
    CONFIG_FLAG_DARK_THEME, CONFIG_FLAG_KILL_SWITCH, CONFIG_FLAG_SAFE_SEARCH,
    CONFIG_FLAG_SCREEN_OFF_CUTOFF, CONFIG_SYNC_AD2_PREFIX, CONFIG_SYNC_CODE_PREFIX,
    CONFIG_SYNC_VERSION, PAIRING_WINDOW_SECONDS, QR_PROTOCOL_VERSION,
};
pub use qr_decode::{decode_qr_from_bytes, decode_qr_from_rgba};
pub use sas::{compute_sas_code, PairingChallenge, PairingSession, PairingState, MAX_SAS_ATTEMPTS};
