<p align="center">
  <img src="assets/logo.svg" alt="AdSinkDNS Logo" width="128" height="128" />
</p>

<h1 align="center">AdSinkDNS</h1>

<p align="center">
  <strong>Local-first DNS sinkhole, ad &amp; tracker blocker, SafeSearch enforcer, and signed config sync in Rust &amp; Flutter.</strong>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-GPL--3.0--only-28C752.svg" alt="License: GPL-3.0-only" /></a>
  <a href="https://codeberg.org/gilnett/adsinkdns"><img src="https://img.shields.io/badge/Codeberg-Primary%20EU%20Repo-2185D0?logo=codeberg&logoColor=white" alt="Codeberg Primary EU Repo" /></a>
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/Security-Policy-E3B341.svg" alt="Security Policy" /></a>
  <a href="docs/ARCHITECTURE.md"><img src="https://img.shields.io/badge/Docs-Architecture-A371F7.svg" alt="Architecture Docs" /></a>
  <a href="https://buymeacoffee.com/gilnett"><img src="https://img.shields.io/badge/Buy%20Me%20a%20Coffee-gilnett-FFDD00?style=flat&logo=buymeacoffee&logoColor=black" alt="Buy Me a Coffee" /></a>
  <a href="https://github.com/sponsors/gilnett"><img src="https://img.shields.io/badge/Sponsor-gilnett-EA4AAA?style=flat&logo=githubsponsors&logoColor=white" alt="GitHub Sponsors" /></a>
</p>

<p align="center">
  <a href="#overview">Overview</a> •
  <a href="#windows-desktop-screenshots">Windows Desktop</a> •
  <a href="#android-mobile-screenshots">Android Mobile</a> •
  <a href="#key-features">Key Features</a> •
  <a href="#building-from-source">Build</a> •
  <a href="docs/ARCHITECTURE.md">Architecture</a> •
  <a href="SECURITY.md">Security</a> •
  <a href="CONTRIBUTING.md">Contributing</a> •
  <a href="CODE_OF_CONDUCT.md">Code of Conduct</a> •
  <a href="LICENSE">License</a>
</p>

---

## Overview

**AdSinkDNS** is a zero-telemetry, local-first DNS sinkhole and ad/tracker filtering suite built in **Rust** (`adsinkdns-core`, `adsinkdns-bridge`) with a cross-platform **Flutter** interface (`app/`) for **Windows Desktop** and **Android**:

- **Primary Repository (EU)**: [https://codeberg.org/gilnett/adsinkdns](https://codeberg.org/gilnett/adsinkdns) *(Pull Requests & Releases)*
- **GitHub Mirror**: [https://github.com/gilnett/adsinkdns](https://github.com/gilnett/adsinkdns) *(auto-mirrored from Codeberg; GitHub Issues welcome for bug reports)*
- **Technical Architecture**: See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)

---

## Windows Desktop Screenshots

<p align="center">
  <img src="assets/pc-console.jpg" alt="Windows DNS Console" width="420" />
  <img src="assets/pc-logs.jpg" alt="Windows Query Audit Logs" width="420" />
</p>

<p align="center">
  <img src="assets/pc-filters.jpg" alt="Windows Reference-ID Filter Lists" width="420" />
  <img src="assets/pc-sync.jpg" alt="Windows QR &amp; PS1 Config Sync" width="420" />
</p>

---

## Android Mobile Screenshots

<p align="center">
  <img src="assets/android-home.jpg" alt="Android Hexagonal Shield Home" width="205" />
  <img src="assets/android-logs.jpg" alt="Android Live DNS Query Logs" width="205" />
  <img src="assets/android-sync.jpg" alt="Android Anti-Quishing QR Config Sync" width="205" />
  <img src="assets/android-settings.jpg" alt="Android Protection Settings" width="205" />
</p>

---

## Key Features

- **Local DNS Sinkhole & Upstream Forwarder** (Windows & Android)
- **Rootless Android DNS VPN** (User-space interception without root)
- **1-Click Windows System DNS Toggle** (IPv4 & IPv6 routing with automatic DHCP restore)
- **Built-in & Custom Filter Lists** (Offline core list, EasyPrivacy, StevenBlack, AdGuard DNS, Phishing Army, and custom HTTPS lists)
- **Strict SafeSearch Enforcement** (Search engine VIP rewriting at the DNS level)
- **Signed QR & Offline Config Sync** (One-way/two-way PC and Phone sync with Anti-Quishing protection and Opt-In LAN mode)

---

## Building from Source

### 1. Rust Core & FFI Bridge

```powershell
cargo test --workspace -- --test-threads=1
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release -p adsinkdns-bridge
```

### 2. Windows Desktop Release

```powershell
Copy-Item target\release\adsinkdns_bridge.dll app\adsinkdns_bridge.dll -Force
Set-Location app
flutter test
flutter build windows --release
Copy-Item adsinkdns_bridge.dll build\windows\x64\runner\Release\adsinkdns_bridge.dll -Force
```

### 3. Android Release APK (`cargo-ndk`)

```powershell
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -o app\android\app\src\main\jniLibs build --release -p adsinkdns-bridge
Set-Location app
flutter build apk --release
```

---

## Project Governance & Community Files

- **Architecture Specification**: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- **Security Policy & Vulnerability Reporting**: [SECURITY.md](SECURITY.md)
- **Contribution Guidelines**: [CONTRIBUTING.md](CONTRIBUTING.md)
- **Code of Conduct**: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- **License**: [LICENSE](LICENSE) (`GPL-3.0-only`)

---

## Credits & Open-Source Acknowledgments

AdSinkDNS builds upon several outstanding open-source projects:

- **[ZXing-C++](https://github.com/zxing-cpp/zxing-cpp)** (`Apache-2.0`) & **[Android Jetpack CameraX](https://developer.android.com/training/camerax)** (`Apache-2.0`) — zero-Google, offline 60 fps QR code scanning on Android.
- **[Flutter](https://flutter.dev)** (`BSD-3-Clause`) & **[flutter_rust_bridge](https://github.com/fzyzcjy/flutter_rust_bridge)** (`MIT`) — cross-platform UI and Rust FFI bindings.
- **[Tokio](https://tokio.rs)** (`MIT`), **[Rustls](https://github.com/rustls/rustls)** (`Apache-2.0 / MIT`), **[ed25519-dalek](https://github.com/dalek-cryptography/curve25519-dalek)** / **[x25519-dalek](https://github.com/dalek-cryptography/x25519-dalek)** (`BSD-3-Clause`), **[ChaCha20Poly1305](https://github.com/RustCrypto/AEADs)**, **[BLAKE3](https://github.com/BLAKE3-team/BLAKE3)**, and **[Argon2](https://github.com/RustCrypto/password-hashes)** — local async DNS engine and zero-cloud cryptography.
- **[qrcode-rust](https://github.com/kennytm/qrcode-rust)** (`MIT / Apache-2.0`) & **[rqrr](https://github.com/WanzenBug/rqrr)** (`MIT / Apache-2.0`) — pure-Rust QR code generation and offline image decoding.
- **Community DNS Filter Lists** — maintainers of public hosts and ad-blocking blocklists (such as AdAway, HaGeZi, OISD, and StevenBlack) that power DNS-level ad and tracker blocking.

---

## Support & Sponsorship

If you find **AdSinkDNS** valuable for personal privacy, family protection, or network ad-blocking, you can support development via Buy Me a Coffee or GitHub Sponsors:

<p align="left">
  <a href="https://buymeacoffee.com/gilnett"><img src="https://img.shields.io/badge/Buy%20Me%20a%20Coffee-gilnett-FFDD00?style=flat&logo=buymeacoffee&logoColor=black" alt="Buy Me a Coffee" /></a>
  <a href="https://github.com/sponsors/gilnett"><img src="https://img.shields.io/badge/Sponsor-gilnett-EA4AAA?style=flat&logo=githubsponsors&logoColor=white" alt="GitHub Sponsors" /></a>
</p>

- **Buy Me a Coffee**: [https://buymeacoffee.com/gilnett](https://buymeacoffee.com/gilnett)
- **GitHub Sponsors**: [https://github.com/sponsors/gilnett](https://github.com/sponsors/gilnett)

---

## License

Copyright (C) 2026 gilnett

This program is free software: you can redistribute it and/or modify it under the terms of the **GNU General Public License version 3 only** (`GPL-3.0-only`) as published by the Free Software Foundation. See [LICENSE](LICENSE) for the full text.

---

Want to contribute? Please read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request on Codeberg.
