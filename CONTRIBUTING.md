# Contributing to AdSinkDNS

Thank you for your interest in contributing to **AdSinkDNS**. To maintain code quality, deterministic testing, and zero-telemetry security invariants, please review these guidelines before opening an issue or submitting a pull request.

> **Repository & Mirror Policy**: Submit **Pull Requests** on the primary repository on [Codeberg](https://codeberg.org/gilnett/adsinkdns/pulls). Bug reports and feature requests (**Issues**) are welcome on both [Codeberg](https://codeberg.org/gilnett/adsinkdns/issues) and the [GitHub mirror](https://github.com/gilnett/adsinkdns/issues).

---

## 1. Engineering & Code Standards

### Rust Core & FFI Bridge (`core/`, `bridge/`)
- **Edition**: Rust 2021 Edition.
- **Compiler Cleanliness**: Zero warnings under `cargo clippy --workspace --all-targets -- -D warnings`.
- **Error Propagation**: No raw `.unwrap()` in production paths. Propagate errors via `Result` or use documented `.expect("invariant: <reason>")`.
- **Import Discipline**: Avoid glob imports (`use ...::*;`) outside test modules (`use super::*;`).
- **Memory Safety**: Minimal `Arc`/`Mutex` sharing on the hot DNS packet processing path; prioritize zero-copy borrowing and channel streaming.

### Flutter Client (`app/`)
- Single unified Flutter codebase supporting both **Android** (`< 720px`) and **Windows Desktop** (`>= 720px`).
- Consistent Dark OLED and Light themes.
- Zero external tracking, analytics, or telemetry SDKs.

---

## 2. Test Architecture & Organization

AdSinkDNS strictly separates **Unit Tests** from **Integration Tests** in accordance with Rust and Flutter best practices:

```
adsinkdns/
├── core/
│   ├── src/                         # Unit tests (internal algorithms & private helpers)
│   │   ├── dns/
│   │   │   ├── server.rs            # Production code
│   │   │   └── server_tests.rs      # Companion unit tests (Approach 2)
│   │   └── pairing/
│   │       ├── qr.rs                # Production code
│   │       └── qr_tests.rs          # Companion unit tests (Approach 2)
│   └── tests/                       # Integration tests (black-box API verification)
│       └── integration_pairing_and_transfer.rs
├── bridge/
│   └── src/ffi_c_api.rs             # C-ABI FFI contract & gating tests
└── app/
    ├── test/widget_test.dart        # Desktop & mobile UI widget suites
    └── android/app/src/test/        # Android VpnService packet codec tests
```

### Unit Tests (`src/`) — Companion Submodule Strategy (Approach 2)
- Unit tests verify boundary conditions, bit-flip resilience, cryptographic MAC tags, and private helper routines.
- In Rust, tests placed outside `src/` (in a top-level `tests/` directory) cannot access private functions or internal fields without artificially exposing them as `pub`.
- **Convention**: For files exceeding 500 lines or containing extensive fuzzing matrices, extract tests into a companion file inside `src/` (e.g. `server_tests.rs` alongside `server.rs`), linked via:
  ```rust
  #[cfg(test)]
  #[path = "server_tests.rs"]
  mod tests;
  ```
- This ensures complete access to internal invariants while keeping the production source files clean and readable.

### Integration Tests (`core/tests/`)
- Black-box scenarios testing the crate public interface from the outside (e.g., simulating a client connecting to the sinkhole proxy or establishing an end-to-end peer transfer session).

---

## 3. Pre-Submission Verification Matrix

Before submitting any pull request, ensure all local checks pass cleanly:

```powershell
# 1. Rust Core & Bridge unit + integration tests (isolated single-thread execution)
cargo test --workspace -- --test-threads=1

# 2. Rust static analysis & clippy invariants
cargo clippy --workspace --all-targets -- -D warnings

# 3. Flutter widget & UI compliance tests
Set-Location app
flutter test
Set-Location ..
```

---

## 4. Platform Quick-Start & Development

### A. Windows Desktop
```powershell
# 1. Build Rust FFI bridge DLL
cargo build --release -p adsinkdns-bridge

# 2. Copy DLL to Flutter app directory
Copy-Item target\release\adsinkdns_bridge.dll app\adsinkdns_bridge.dll -Force

# 3. Run Flutter desktop in debug mode
Set-Location app
flutter run -d windows

# 4. Build Windows Desktop release
flutter build windows --release
Copy-Item adsinkdns_bridge.dll build\windows\x64\runner\Release\adsinkdns_bridge.dll -Force
```

---

### B. Android Development (Emulator & Physical Device via ADB)

#### 1. Android Virtual Device (AVD / Emulator)
- Create or launch an Android AVD (x86_64 target with Google APIs, API level 30+ recommended):
  ```powershell
  emulator -avd Pixel_7_API_34 -dns-server 10.0.2.3
  ```
- Compile the x86_64 native Rust bridge:
  ```powershell
  cargo ndk -t x86_64 -o app\android\app\src\main\jniLibs build --release -p adsinkdns-bridge
  ```
- Run Flutter on the emulator:
  ```powershell
  Set-Location app
  flutter run -d emulator
  ```
- In the emulator, activate the hexagonal shield to start the local `AdSinkDnsVpnService` DNS tunnel.

#### 2. Physical Android Device via ADB
- Enable **USB Debugging** on your Android smartphone and connect via USB or Wi-Fi pairing.
- Verify ADB detection:
  ```powershell
  adb devices
  ```
- Compile all Android architectures (`arm64-v8a`, `armeabi-v7a`, `x86_64`):
  ```powershell
  cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -o app\android\app\src\main\jniLibs build --release -p adsinkdns-bridge
  ```
- Deploy to your device:
  ```powershell
  Set-Location app
  flutter run -d <device_id> --release
  ```
- Monitor real-time VPN packet interception and local resolver logs:
  ```powershell
  adb logcat -s AdSinkDnsVpnService:D flutter:I
  ```
- **Local Network / Deco Testing**: If testing local sync between your PC and Phone across a home mesh router (e.g. TP-Link Deco), ensure both devices are connected to the same subnet (PC on Ethernet, Phone on Wi-Fi share the same bridge).

---

## 5. Git Hygiene & Pull Request Discipline

- **Single Responsibility (Atomic PRs)**: Exactly one feature, one bugfix, or one documentation task per branch (`1 PR = 1 responsibility`).
- **Branch Naming**: Use descriptive prefixes: `feat/<name>`, `fix/<name>`, `docs/<name>`, `test/<name>`, `chore/<name>`.
- **Commit Titles**: Keep git commit titles under 72 characters, written in English and prefixed with standard conventional commit tags (`feat:`, `fix:`, `docs:`, `test:`, `refactor:`).
- **No Force Pushes on Main**: The `main` branch is protected.
- **License Agreement**: All contributions are licensed under the **GNU General Public License version 3 only** (`GPL-3.0-only`).
