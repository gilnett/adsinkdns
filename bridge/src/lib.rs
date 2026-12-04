#[cfg(target_os = "android")]
pub mod android_jni;
pub mod api;
pub mod ffi_c_api;
pub mod internal_helpers;

pub use ffi_c_api::{adsinkdns_ffi_free_buf, adsinkdns_ffi_json_call};
