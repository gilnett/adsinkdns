# Building AdSinkDNS from Source

This guide covers building the Rust engine (`adsinkdns-core`, `adsinkdns-bridge`) and the Flutter client (`app/`) for Windows Desktop and Android.

For system internals and protocol specifications, see [ARCHITECTURE.md](ARCHITECTURE.md).

---

## 1. Rust Core & FFI Bridge

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace -- --test-threads=1
cargo build --release -p adsinkdns-bridge
```

---

## 2. Windows Desktop Release

```powershell
Copy-Item target\release\adsinkdns_bridge.dll app\adsinkdns_bridge.dll -Force
Set-Location app
flutter analyze
flutter test
flutter build windows --release
Copy-Item adsinkdns_bridge.dll build\windows\x64\runner\Release\adsinkdns_bridge.dll -Force
```

Verify SHA-256 parity between `target\release\adsinkdns_bridge.dll` and `app\build\windows\x64\runner\Release\adsinkdns_bridge.dll` before packaging or installing.

---

## 3. Android APK (`cargo-ndk`)

Ensure rustup's `cargo`/`rustc` precedes any standalone toolchain on `PATH`:

```powershell
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -o app\android\app\src\main\jniLibs build --release -p adsinkdns-bridge
Set-Location app
flutter build apk --release
```

Note: `buildTypes.release` does not ship with a hardcoded debug signing config. Configure your own private release keystore via local `app/android/key.properties` (excluded from Git) before distributing signed release APKs, or use `flutter build apk --debug --target-platform android-arm64` for local device testing.

Run Android Kotlin JVM unit tests from `app/android/`:

```powershell
.\gradlew.bat testDebugUnitTest
```
