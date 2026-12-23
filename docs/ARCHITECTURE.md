# AdSinkDNS Architecture

This document describes the internal architecture, crate boundaries, DNS packet processing pipeline, Reference-ID filter synchronization protocol, and security invariants of **AdSinkDNS**.

---

## 1. Workspace Layout

AdSinkDNS is organized as a single Rust + Flutter monorepo with strict separation between core protocol logic, FFI transport, and platform UI:

```text
adsinkdns/
├── core/                 # Pure Rust engine (DNS, Filter Catalog, Ed25519 Pairing, LAN Discovery, Storage)
│   └── tests/            # Black-box Rust integration test suites
├── bridge/               # C-ABI JSON FFI layer, Android JNI (:vpn DNS-only), & background HTTPS filter hydration
├── app/                  # Cross-platform Flutter client (Windows Desktop & Android VPN)
│   ├── android/          # Kotlin VpnService (AdSinkDnsVpnService.kt), Zero-GMS CameraX + ZXing-C++ QR, & Kotlin unit tests
│   ├── windows/          # Win32 native C++ runner (systray, background mode, startup registry)
│   ├── lib/              # Adaptive UI (< 720px Mobile Shield / >= 720px Desktop Console)
│   └── test/             # Flutter widget & contract test suites
├── tests_e2e_v02/        # Opaque-box 4-tier E2E test suite (FFI, UI, PowerShell)
├── assets/               # Vector logo and UI screenshots
└── docs/                 # Technical architecture and protocol specifications
```

---

## 2. Core Engine (`adsinkdns-core`)

### 2.1 RFC 1035 DNS Sinkhole, Split-Horizon LAN & Upstream Forwarder (`core/src/dns/server.rs`)
- **Dual-Stack Local Binding & Process Isolation**:
  - On Desktop (Windows), binds simultaneously to `127.0.0.1:53` (UDP/TCP), `[::1]:53` (UDP/TCP), and `127.0.0.1:15353` (UDP/TCP).
  - On Android, the isolated `:vpn` process (`AdSinkDnsVpnService`) initializes the Rust engine in DNS-only mode (`AdSinkDnsEngine::init_dns_only`) on `127.0.0.1:15353`, receiving raw DNS payloads extracted from the virtual TUN interface (`10.215.173.1/30`, virtual DNS `10.215.173.2:53`) without binding LAN sync ports or broadcasting discovery beacons.
- **Packet Validation & Pointer Loop Guard**:
  - Rejects packets exceeding `4096` bytes (`MAX_DNS_PACKET_LEN`) and caps compression pointer jumps at `16` (`MAX_QNAME_JUMPS`) to prevent CPU infinite-loop denial of service on malformed packets.
- **Resolution Pipeline**:
  1. **Allowlist & Custom Rules**: Evaluated first with subdomain hierarchy matching (`matches_domain_or_parent`).
  2. **Local LAN & Essential Printer/Driver Protection**: Local LAN/printer domains (single-label hostnames, `.local`, `.lan`, `.home`, `.home.arpa`, `.localdomain`, `.internal`, `.box`, `.fritz.box`, `.in-addr.arpa`, `.ip6.arpa`, `_ipp._tcp.*`, `_ipps._tcp.*`, `_printer._tcp.*`) and essential Windows Update / printer driver domains (HP, Epson, Brother, Canon, Lexmark) are protected from accidental third-party catalog blocks (`REF #1..#5`), while explicit user Custom Rules still take precedence.
  3. **Catalog & Custom Filter Lists (`REF #1..#5`)**: `O(1)` BLAKE3-hashed lookup across active catalog lists and custom `https://` lists. Blocked `A` queries return `0.0.0.0`; blocked `AAAA` queries return `::`.
  4. **SafeSearch & Extended SafeSearch (`core/src/dns/safesearch.rs`)**: Rewrites search engine domains (`www.google.com`, `www.bing.com`, `duckduckgo.com`, and optionally YouTube Restricted Mode) to their respective VIP addresses when enabled.
  5. **Split-Horizon Forwarding**: Local LAN / printer queries are forwarded to auto-detected RFC 1918 local gateway DNS (`local_upstreams`, e.g. `192.168.x.1:53` on Windows). Public allowed queries are forwarded asynchronously over UDP (with automatic TCP fallback on `TC=1` truncation) to upstream resolvers (`1.1.1.1:53`, `8.8.8.8:53`), excluding the VPN app's own socket on Android via `VpnService.Builder.addDisallowedApplication`.
- **Bounded Lock-Free Telemetry**:
  - `DnsServerMetrics` tracks `total_queries` and `blocked_queries` with `AtomicU64` counters and maintains a bounded 50-entry `VecDeque<DnsQueryLog>` ring buffer.

### 2.2 Reference-ID Filter Engine (`core/src/dns/filter.rs`)
Instead of transferring hundreds of thousands of raw domain strings during device synchronization, AdSinkDNS assigns immutable Reference IDs (`REF #1` through `REF #5`) to its built-in and installable filter catalog:

| Ref ID | Filter List Name | Source / Format | Default |
| :--- | :--- | :--- | :--- |
| `REF #1` | AdSinkDNS Core Ads & Trackers | `builtin://adsinkdns-core` (Offline seed) | Enabled |
| `REF #2` | EasyPrivacy | `https://easylist.to/easylist/easyprivacy.txt` (AdBlock) | Enabled |
| `REF #3` | StevenBlack Unified | `https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts` (Hosts) | Enabled |
| `REF #4` | AdGuard DNS Filter | `https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt` (AdBlock) | Enabled |
| `REF #5` | Security & Anti-Phishing Shield | `https://phishing.army/download/phishing_army_blocklist.txt` (Domain list) | Disabled |

- **Dual-Format Parser**: Parses both `hosts` syntax (`0.0.0.0 domain.tld`, `127.0.0.1 domain.tld`) and AdBlock DNS syntax (`||domain.tld^` and `@@||exception^`), normalizing domains while ignoring cosmetic HTML/CSS rules.
- **Disk Cache**: Downloaded filter lists are persisted atomically in `filter_cache/` via `LocalStore` so subsequent restarts operate offline without network latency.

### 2.3 Ed25519 Pairing, LAN Discovery & Anti-Quishing Config Sync (`core/src/pairing/qr.rs`, `core/src/net/discovery.rs`)
- **Compact `PS1:...` Sync Format**:
  - Encodes enabled catalog Reference IDs (`F=1,2,3,4`), custom HTTPS filter URLs (`U=...`), custom domain rules (`D=...`), security/theme flags (`INC`, `KS`, `SS`, `SC`, `TH`), and a BLAKE3/Ed25519 signature (`SIG=...`).
  - Shared across QR Code, Wi-Fi Push, Auto-Sync, and `Manual` code, all honoring the `Include Security & Theme Settings` toggle.
- **Signed LAN Discovery & Goodbye Beacons**:
  - Peers advertise Ed25519-signed UDP/mDNS discovery beacons (`DiscoveryBeacon`).
  - On shutdown (when an unpaired device disables Wi-Fi Sync), `LanDiscoveryService::shutdown()` stops the heartbeat ticker and broadcasts a signed goodbye beacon (`listen_port: 0`) so peers evict it immediately.
- **Paired-Admin Enforcement & Anti-Quishing Guards**:
  - Once a `User` device is paired to an `Admin`, Wi-Fi Sync is locked ON (`Locked ON`), incoming LAN pushes and `Manual` sync codes are restricted strictly to the paired Admin, and incoming pushes wake the Flutter UI event loop immediately (`tokio::sync::Notify`) to refresh filter lists and `Live Activity` (`HH:MM:SS`).
  - `inspect_raw_uri_safety` rejects raw web URLs (`http://`, `https://`), script/intent URIs (`javascript:`, `data:`, `file://`, `intent:`, `tel:`, `mailto:`), and Unicode Bidi override characters (`U+202A..U+202E`, `U+2066..U+2069`) before any JSON or `PS1` deserialization occurs.
  - LAN pairing payloads strictly enforce RFC 1918 / loopback IPv4 addresses (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `127.0.0.0/8`) and a 180-second freshness window.

---

## 3. FFI Bridge (`adsinkdns-bridge`)

- Exposes a single C-ABI entry point (`adsinkdns_ffi_json_call`) paired with explicit Rust allocator deallocation (`adsinkdns_ffi_free_buf`), plus lightweight JNI entry points (`bridge/src/android_jni.rs`) for the Android `:vpn` process.
- Runs a dedicated multi-threaded Tokio runtime (`adsinkdns-bridge-rt`) that manages the UDP/TCP DNS proxy sockets, reactive LAN peer/push notifications (`wait_lan_peers_changed`), and non-blocking background HTTPS filter list hydration (`spawn_background_filter_hydration`).
