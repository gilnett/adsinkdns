use adsinkdns_core::dns::filter::{is_local_lan_domain, validate_custom_filter_url};
use adsinkdns_core::pairing::qr_decode::decode_qr_from_bytes;

#[test]
fn rc16_filter_utf8_no_panic_query_reject_and_local_lan_hardening() {
    // 1. Multi-byte UTF-8 input must return Err without panicking on byte index 8
    let utf8_bad = "ééééé"; // 10 bytes, char boundary not at byte 8
    assert!(
        validate_custom_filter_url(utf8_bad).is_err(),
        "non-ASCII UTF-8 URL must return Err without panicking"
    );

    // 2. User-supplied custom filter URLs must reject query strings and fragments
    assert!(
        validate_custom_filter_url("https://example.com/list.txt?secret=1").is_err(),
        "custom filter URL with query string must be rejected"
    );
    assert!(
        validate_custom_filter_url("https://example.com/list.txt#frag").is_err(),
        "custom filter URL with fragment must be rejected"
    );
    assert!(
        validate_custom_filter_url("https://example.com/hosts.txt").is_ok(),
        "clean HTTPS custom filter URL must be accepted"
    );

    // 3. .box is a public gTLD and must NOT bypass DNS filtering; .fritz.box stays local
    assert!(
        !is_local_lan_domain("ads.evil.box"),
        "public .box gTLD must not be treated as a local LAN domain"
    );
    assert!(
        is_local_lan_domain("router.fritz.box"),
        ".fritz.box must remain treated as a local LAN domain"
    );

    // 4. DNS-SD prefixes must require a local suffix (never bypass public domains)
    assert!(
        !is_local_lan_domain("_ipp._tcp.tracker.example.com"),
        "DNS-SD prefix on a public domain must not bypass DNS filtering"
    );
    assert!(
        is_local_lan_domain("_ipp._tcp.local"),
        "DNS-SD prefix on .local must remain treated as a local LAN domain"
    );
}

#[test]
fn rc18_qr_decode_rejects_oversized_input_buffer() {
    let huge = vec![0u8; 16 * 1024 * 1024 + 1];
    let err = decode_qr_from_bytes(&huge).expect_err("oversized QR image buffer must be rejected");
    assert!(
        err.to_string().contains("exceeds") || err.to_string().contains("limit"),
        "expected size-limit error, got: {err}"
    );
}
