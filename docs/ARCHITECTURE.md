# AdSinkDNS Architecture

AdSinkDNS combines a **Rust** DNS & security engine with a **Flutter** UI for **Windows Desktop** and **Android**. Everything runs locally on the device with zero cloud dependency.

---

## 1. Repository Layout

```text
adsinkdns/
├── core/           # Rust engine: DNS proxy, 14-list filter catalog, binary index, crypto & pairing
├── bridge/         # C-ABI JSON FFI layer (Windows) & JNI bridge (Android)
├── app/            # Flutter client (Windows Desktop runner + Android Kotlin VPN & QR scanner)
├── docs/           # Architecture & developer build guides
├── scripts/        # Version, FFI contract, and catalog parity checks
└── tests_e2e_v02/  # Opaque-box E2E test suites (PowerShell & Flutter)
```

---

## 2. DNS Resolution Pipeline (`core/src/dns/`)

Every DNS query passes through a deterministic local pipeline:

1. **Allowlist & Custom Rules**: User allowlist overrides all blocks; explicit custom block rules override third-party lists.
2. **DoH Canary & Local LAN Protection**:
   - Returns `NXDOMAIN` for Mozilla's `use-application-dns.net` and RFC 9462 DDR `_dns.resolver.arpa` to prevent silent auto-DoH bypass.
   - Never forwards `.local`, `.lan`, or `.home.arpa` queries to public upstreams, and protects local printers and essential OS/driver domains from third-party list false positives.
3. **14-List Filter Catalog & Binary Index**: `O(1)` BLAKE3-hashed lookup across active lists (`filter_index.bin`, verified by a 32-byte BLAKE3 trailer, automatically rebuilt on schema `v1 -> v2` upgrades). Blocked `A` returns `0.0.0.0`, blocked `AAAA` returns `::`.
4. **SafeSearch & Upstream Forwarding**: Optional SafeSearch and YouTube Restricted Mode rewriting; allowed queries are forwarded over UDP/TCP to local router DNS (for LAN) or upstream resolvers (`1.1.1.1`, `8.8.8.8`).

---

## 3. Built-In Filter Catalog (`REF #1..#14`)

Devices sync compact Reference IDs instead of raw domain lists (`REF #1..#4` enabled by default, `REF #5..#14` opt-in):

| Ref ID | Filter List | Default |
| :--- | :--- | :---: |
| `REF #1` | AdSinkDNS Core (offline seed) | Enabled |
| `REF #2` | EasyPrivacy | Enabled |
| `REF #3` | StevenBlack Unified Hosts | Enabled |
| `REF #4` | AdGuard DNS Filter | Enabled |
| `REF #5` | Phishing Army | Disabled |
| `REF #6..#14` | HaGeZi Multi PRO, OISD Big, Peter Lowe's List, HaGeZi Windows & Office Tracker, URLHaus, WindowsSpyBlocker (Spy), HaGeZi Samsung Tracker, HaGeZi TikTok Tracker, HaGeZi Gambling | Disabled |

Custom `https://` lists are validated against SSRF (blocking loopback, RFC 1918, link-local, and local hostnames) and cached locally.

---

## 4. Device Sync, Admin Auth & Security (`core/src/pairing/`, `core/src/crypto/`)

- **Compact Sync (`AD2:` & Legacy `PS1:`)**: `AD2:` encodes the 14-list catalog, custom rules, allowlist, and settings flags with a BLAKE3 MAC, while preserving backward compatibility with `PS1:` and Ed25519-signed JSON payloads.
- **Anti-Quishing & LAN Gating**: Rejects raw web/script URIs (`http:`, `javascript:`, `intent:`, etc.) and Unicode Bidi overrides; LAN sync requires Ed25519 signatures, RFC 1918 addresses, a 180s freshness window, and paired-Admin / trusted-peer verification.
- **Local Admin Vault & 2FA**: Optional Argon2id + ChaCha20-Poly1305 local Admin vault on-device, with X25519 + Ed25519 2FA elevation for managed devices.

---

## 5. Platform Integration

- **Windows Desktop (`app/windows/`)**: Binds `127.0.0.1:53`, `[::1]:53`, and `127.0.0.1:15353`, toggles system DNS with automatic DHCP restore, enforces single-instance focus, supports background system tray mode, and provides safe `--install-update` handoff.
- **Android (`app/android/`)**: Rootless user-space `VpnService` (`10.215.173.1/24` -> `10.215.173.2:53`, plus IPv6 sinkhole `fd00:ad51::1/128` -> `fd00:ad51::2`) backed by `AdSinkDnsEngine::init_dns_only` on `127.0.0.1:15353`, with Zero-GMS CameraX + ZXing-C++ QR scanning.
