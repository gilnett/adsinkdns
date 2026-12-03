# AdSinkDNS Roadmap

## v0.2.2 (Current)
- Rebranded **PrivSuite → AdSinkDNS** with unified borderless shield logo across SVG, PNG, ICO, and Android mipmaps.
- Real Wi-Fi LAN peer discovery (`42424` UDP + mDNS) and signed TCP config sync (`15354`) with cryptographic ACK.
- Hash-based **Auto-Sync (On Change)** using BLAKE3 config digests, plus visible sync timestamp and target device name.
- Windows **Open in Background (System Tray)** via native Win32 `Shell_NotifyIconW`.
- Isolated Android `:vpn` process (`START_STICKY`) with silent Metric-style VPN/DNS status notification.
- Dynamic app version display (`v<CARGO_PKG_VERSION>`) synced automatically from Rust core/bridge.

---

## v0.3.0 (Planned)

### 1. Cross-OS Update Checker (Windows, Android, macOS, Linux)
- **Zero-telemetry release check** against Codeberg Releases API (`https://codeberg.org/api/v1/repos/gilnett/adsinkdns/releases/latest`), opt-in / on-demand from Settings.
- **Per-OS artifact resolution**:
  - **Windows** (`x86_64`): `adsinkdns-v*-windows-x64.zip` / installer
  - **Android** (`arm64-v8a`, `armeabi-v7a`, `x86_64`): `adsinkdns-v*-android.apk`
  - **macOS** (`universal`): `adsinkdns-v*-macos-universal.dmg`
  - **Linux** (`x86_64`, `aarch64`): `adsinkdns-v*-linux-x86_64.AppImage` / `.tar.gz`
- **Cryptographic verification**: fetch `SHA256SUMS.txt` alongside release metadata and verify SHA-256 checksums before presenting or applying any update.

### 2. Encrypted DNS Upstreams (DoH / DoT)
- Native DNS-over-HTTPS (RFC 8484) and DNS-over-TLS (RFC 7858) upstream forwarders with pinned/system root verification.

### 3. iOS & Desktop Expansion (macOS / Linux)
- **iOS**: `NEPacketTunnelProvider` Network Extension running in an isolated system-managed process sharing `LocalStore` via App Group.
- **macOS & Linux**: native DNS system toggle (`scutil` / `systemd-resolved`) and system tray integration.

### 4. Per-App Firewall Enforcement on Android
- Wire `FirewallPolicyEngine` (`wifi_only`, `isolated`, `screen_off_cutoff`) into `AdSinkDnsVpnService.Builder.addDisallowedApplication` / `addAllowedApplication`.
