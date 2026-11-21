# PrivSuite Architecture

This document describes the internal architecture, crate boundaries, DNS packet processing pipeline, Reference-ID filter synchronization protocol, and security invariants of **PrivSuite**.

---

## 1. Workspace Layout

PrivSuite is organized as a single Rust + Flutter monorepo with strict separation between core protocol logic, FFI transport, and platform UI:

```text
privsuite/
├── core/                 # Pure Rust engine (DNS, Filter Catalog, Ed25519 Pairing, Storage)
├── bridge/               # C-ABI JSON FFI layer & background HTTPS filter hydration
├── app/                  # Cross-platform Flutter client (Windows Desktop & Android VPN)
│   ├── android/          # Kotlin VpnService (PrivSuiteVpnService.kt) & Camera2 QR capture
│   ├── windows/          # Win32 native runner
│   └── lib/              # Adaptive UI (< 720px Mobile Shield / >= 720px Desktop Console)
├── assets/               # Vector logo and UI screenshots
└── docs/                 # Technical architecture and protocol specifications
```

---

## 2. Core Engine (`privsuite-core`)

### 2.1 RFC 1035 DNS Sinkhole & Upstream Forwarder (`core/src/dns/server.rs`)
- **Dual-Stack Local Binding**:
  - On Desktop (Windows), binds simultaneously to `127.0.0.1:53` (UDP/TCP), `[::1]:53` (UDP/TCP), and `127.0.0.1:15353` (UDP/TCP).
  - On Android, binds to `127.0.0.1:15353`, receiving raw DNS payloads extracted by `PrivSuiteVpnService` from the virtual TUN interface (`10.215.173.1/30`, virtual DNS `10.215.173.2:53`).
- **Packet Validation & Pointer Loop Guard**:
  - Rejects packets exceeding `4096` bytes (`MAX_DNS_PACKET_LEN`) and caps compression pointer jumps at `16` (`MAX_QNAME_JUMPS`) to prevent CPU infinite-loop denial of service on malformed packets.
- **Resolution Pipeline**:
  1. **Allowlist & Custom Rules**: Evaluated first with subdomain hierarchy matching (`matches_domain_or_parent`).
  2. **Catalog & Custom Filter Lists (`REF #1..#5`)**: `O(1)` hash-set lookup across active catalog lists and custom `https://` lists. Blocked `A` queries return `0.0.0.0`; blocked `AAAA` queries return `::`.
  3. **SafeSearch Enforcement (`core/src/dns/safesearch.rs`)**: Rewrites search engine domains (`www.google.com`, `www.bing.com`, `duckduckgo.com`) to their respective SafeSearch VIP addresses when enabled.
  4. **Upstream Forwarding**: Allowed queries are forwarded asynchronously over UDP (with automatic TCP fallback when `TC=1` truncation is signaled) to configured upstream resolvers (`1.1.1.1:53`, `8.8.8.8:53`), excluding the VPN app's own socket on Android via `VpnService.Builder.addDisallowedApplication`.
- **Bounded Lock-Free Telemetry**:
  - `DnsServerMetrics` tracks `total_queries` and `blocked_queries` with `AtomicU64` counters and maintains a bounded 50-entry `VecDeque<DnsQueryLog>` ring buffer.

### 2.2 Reference-ID Filter Engine (`core/src/dns/filter.rs`)
Instead of transferring hundreds of thousands of raw domain strings during device synchronization, PrivSuite assigns immutable Reference IDs (`REF #1` through `REF #5`) to its built-in and installable filter catalog:

| Ref ID | Filter List Name | Source / Format | Default |
| :--- | :--- | :--- | :--- |
| `REF #1` | PrivSuite Core Ads & Trackers | `builtin://privsuite-core` (Offline seed) | Enabled |
| `REF #2` | EasyPrivacy | `https://easylist.to/easylist/easyprivacy.txt` (AdBlock) | Enabled |
| `REF #3` | StevenBlack Unified | `https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts` (Hosts) | Enabled |
| `REF #4` | AdGuard DNS Filter | `https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt` (AdBlock) | Enabled |
| `REF #5` | Security & Anti-Phishing Shield | `https://phishing.army/download/phishing_army_blocklist.txt` (Domain list) | Disabled |

- **Dual-Format Parser**: Parses both `hosts` syntax (`0.0.0.0 domain.tld`, `127.0.0.1 domain.tld`) and AdBlock DNS syntax (`||domain.tld^`), normalizing domains while ignoring cosmetic HTML/CSS rules and exception rules (`@@||`).
- **Disk Cache**: Downloaded filter lists are persisted atomically in `filter_cache/` via `LocalStore` so subsequent restarts operate offline without network latency.

### 2.3 Ed25519 Pairing & Anti-Quishing Config Sync (`core/src/pairing/qr.rs`)
- **Compact `PS1:...` Sync Format**:
  - Encodes enabled catalog Reference IDs (`F=1,2,3,4`), custom HTTPS filter URLs (`U=...`), custom domain rules (`D=...`), security toggles (`KS`, `SS`, `SC`, `TH`), and an Ed25519 signature prefix (`SIG=...`).
  - Fits inside a single low-density QR code that can be scanned directly from the PC screen by the phone camera without requiring a webcam on the PC.
- **Anti-Quishing & RFC 1918 Guards**:
  - `inspect_raw_uri_safety` rejects raw web URLs (`http://`, `https://`), script/intent URIs (`javascript:`, `data:`, `file://`, `intent://`, `tel:`, `mailto:`), and Unicode Bidi override characters (`U+202A..U+202E`, `U+2066..U+2069`) before any JSON or `PS1` deserialization occurs.
  - LAN pairing payloads strictly enforce RFC 1918 / loopback IPv4 addresses (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `127.0.0.0/8`) and a 180-second freshness window.

---

## 3. FFI Bridge (`privsuite-bridge`)

- Exposes a single C-ABI entry point (`privsuite_ffi_json_call`) paired with explicit Rust allocator deallocation (`privsuite_ffi_free_buf`).
- Runs a dedicated multi-threaded Tokio runtime (`privsuite-bridge-rt`) that manages the UDP/TCP DNS proxy sockets and performs non-blocking background HTTPS filter list hydration (`spawn_background_filter_hydration`) on startup and when catalog lists are toggled.
