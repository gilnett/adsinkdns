<p align="center">
  <img src="assets/logo.svg" alt="AdSinkDNS Logo" width="128" height="128" />
</p>

<h1 align="center">AdSinkDNS</h1>

<p align="center">
  <strong>System-wide local DNS shield, tracker &amp; phishing blocker, SafeSearch enforcer, and offline device sync for Windows and Android.</strong>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-GPL--3.0--only-28C752.svg" alt="License: GPL-3.0-only" /></a>
  <a href="https://codeberg.org/gilnett/adsinkdns/releases"><img src="https://img.shields.io/badge/Codeberg-Releases-2185D0?logo=codeberg&logoColor=white" alt="Codeberg Releases" /></a>
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/Security-Policy-E3B341.svg" alt="Security Policy" /></a>
  <a href="docs/ARCHITECTURE.md"><img src="https://img.shields.io/badge/Docs-Technical-A371F7.svg" alt="Technical Documentation" /></a>
  <a href="https://buymeacoffee.com/gilnett"><img src="https://img.shields.io/badge/Buy%20Me%20a%20Coffee-gilnett-FFDD00?style=flat&logo=buymeacoffee&logoColor=black" alt="Buy Me a Coffee" /></a>
  <a href="https://github.com/sponsors/gilnett"><img src="https://img.shields.io/badge/Sponsor-gilnett-EA4AAA?style=flat&logo=githubsponsors&logoColor=white" alt="GitHub Sponsors" /></a>
</p>

<p align="center">
  <a href="#overview">Overview</a> •
  <a href="#windows-desktop">Windows Desktop</a> •
  <a href="#android-mobile">Android Mobile</a> •
  <a href="#key-features">Features</a> •
  <a href="#documentation--developers">Documentation</a> •
  <a href="#support">Support</a> •
  <a href="#license">License</a>
</p>

---

## Overview

**AdSinkDNS** is a zero-telemetry, local-first DNS firewall and privacy shield for **Windows** and **Android** — filtering ads, trackers, phishing, and unwanted content across your entire device, with no online account, no cloud server, and no external dependency (optional local-only Admin account stays on your device).

- **Download & Primary Repository (EU)**: [https://codeberg.org/gilnett/adsinkdns/releases](https://codeberg.org/gilnett/adsinkdns/releases)
- **GitHub Mirror & Bug Reports**: [https://github.com/gilnett/adsinkdns](https://github.com/gilnett/adsinkdns) *(auto-mirrored from Codeberg; GitHub Issues welcome)*
- **Technical Documentation**: See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/BUILDING.md](docs/BUILDING.md)

---

## Windows Desktop

<p align="center">
  <img src="assets/pc-console.jpg" alt="Windows DNS Console" width="420" />
  <img src="assets/pc-logs.jpg" alt="Windows Query Audit Logs" width="420" />
</p>

<p align="center">
  <img src="assets/pc-filters.jpg" alt="Windows Filter Lists" width="420" />
  <img src="assets/pc-sync.jpg" alt="Windows QR &amp; Local Sync" width="420" />
</p>

---

## Android Mobile

<p align="center">
  <img src="assets/android-home.jpg" alt="Android Shield Home" width="205" />
  <img src="assets/android-logs.jpg" alt="Android Live Query Logs" width="205" />
  <img src="assets/android-sync.jpg" alt="Android QR Sync" width="205" />
  <img src="assets/android-settings.jpg" alt="Android Protection Settings" width="205" />
</p>

---

## Key Features

- **System-Wide Blocking on Windows & Android**: Filters ads and trackers across browsers and apps, with no root required on Android.
- **1-Click Windows Protection**: Enables and restores system network settings automatically, with background tray support.
- **Ready-to-Use Filter Catalog**: Includes curated ad, privacy, phishing, telemetry, and gambling blocklists, plus custom block rules and a personal allowlist.
- **SafeSearch & YouTube Restricted Mode**: Optional family-safe filtering for major search engines and YouTube.
- **Offline Device Sync**: Share your rules between PC and phone via QR code or local Wi-Fi, with Admin Lock protection.
- **Privacy-First Updates**: Strictly manual update check from Codeberg Releases with checksum availability indicator.

---

## Documentation & Developers

All technical details and build instructions are kept in separate documents:

- **Building from Source**: [docs/BUILDING.md](docs/BUILDING.md)
- **Technical Architecture**: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- **Security Policy**: [SECURITY.md](SECURITY.md)
- **Contribution Guidelines**: [CONTRIBUTING.md](CONTRIBUTING.md)
- **Code of Conduct**: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)

---

## Credits & Open-Source Acknowledgments

AdSinkDNS builds upon several open-source projects:

- **[ZXing-C++](https://github.com/zxing-cpp/zxing-cpp)** (`Apache-2.0`) & **[Android Jetpack CameraX](https://developer.android.com/training/camerax)** (`Apache-2.0`) — zero-Google, offline 60 fps QR code scanning on Android.
- **[Flutter](https://flutter.dev)** (`BSD-3-Clause`) & **[flutter_rust_bridge](https://github.com/fzyzcjy/flutter_rust_bridge)** (`MIT`) — cross-platform UI and Rust FFI bindings.
- **[Tokio](https://tokio.rs)** (`MIT`), **[Rustls](https://github.com/rustls/rustls)** (`Apache-2.0 / MIT`), **[ed25519-dalek](https://github.com/dalek-cryptography/curve25519-dalek)** / **[x25519-dalek](https://github.com/dalek-cryptography/x25519-dalek)** (`BSD-3-Clause`), **[ChaCha20Poly1305](https://github.com/RustCrypto/AEADs)**, **[BLAKE3](https://github.com/BLAKE3-team/BLAKE3)**, and **[Argon2](https://github.com/RustCrypto/password-hashes)** — local async DNS engine and zero-cloud cryptography.
- **[qrcode-rust](https://github.com/kennytm/qrcode-rust)** (`MIT / Apache-2.0`) & **[rqrr](https://github.com/WanzenBug/rqrr)** (`MIT / Apache-2.0`) — pure-Rust QR code generation and offline image decoding.
- **Community DNS Filter Lists** — maintainers of public hosts and ad-blocking blocklists (AdAway, EasyPrivacy, StevenBlack, AdGuard, Phishing Army, HaGeZi, OISD, Peter Lowe, URLHaus, WindowsSpyBlocker) that power DNS-level ad and tracker blocking.

---

## Support

If you find **AdSinkDNS** useful for personal privacy or family protection, you can support ongoing development:

- **Buy Me a Coffee**: [https://buymeacoffee.com/gilnett](https://buymeacoffee.com/gilnett)
- **GitHub Sponsors**: [https://github.com/sponsors/gilnett](https://github.com/sponsors/gilnett)

---

## License

Copyright (C) 2026 gilnett

Licensed under the **GNU General Public License version 3 only** ([LICENSE](LICENSE)).

---

Want to contribute? Please read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request on Codeberg.
