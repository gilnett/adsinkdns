# PrivSuite v0.2 Opaque-Box E2E Test Suite

This directory contains the requirement-driven, opaque-box end-to-end (E2E) test infrastructure and 4-tier test suite for PrivSuite v0.2.

## Opaque-Box Principles

- **FFI (`flutter_e2e/lib/ffi_client.dart`)**: Interacts exclusively through the public C-ABI exports (`privsuite_ffi_json_call` and `privsuite_ffi_free_buf`) of `privsuite_bridge.dll` using isolated temporary `data_dir` directories. Zero imports from `package:privsuite_app`.
- **Flutter UI (`flutter_e2e/lib/ui_harness.dart`)**: Mounts only the public `PrivSuiteApp` entry widget from `package:privsuite_app/main.dart` with configurable viewport sizes (`< 720px` mobile vs `>= 720px` desktop) and bounded frame pumping. Zero imports from `package:privsuite_app/src/...`.
- **Android & Packaging (`ps_e2e/`)**: Verifies external package, manifest, JNI, release artifact, Zero-GMS, zero-emoji, and English-only contracts.

## 4-Tier Structure

- **Tier 1 (`tier1`)**: Contract & happy-path verification (Category-Partition).
- **Tier 2 (`tier2`)**: Boundary Value Analysis (BVA) and negative/adversarial cases.
- **Tier 3 (`tier3`)**: Pairwise combinatorial cross-feature tests.
- **Tier 4 (`tier4`)**: Real-world application scenarios and release hygiene gates.

## Directory Layout

```text
tests_e2e_v02/
+-- run_e2e.ps1
+-- README.md
+-- ps_e2e/
|   +-- common.ps1
|   +-- tier1_contracts.ps1
|   +-- tier2_boundaries.ps1
|   +-- tier3_pairwise.ps1
|   \-- tier4_release_hygiene.ps1
\-- flutter_e2e/
    +-- pubspec.yaml
    +-- analysis_options.yaml
    +-- lib/
    |   +-- ffi_client.dart
    |   \-- ui_harness.dart
    \-- test/
        +-- tier1/
        +-- tier2/
        +-- tier3/
        \-- tier4/
```

## Running the Suite

Invoke from the repository root with PowerShell 7+:

```powershell
pwsh tests_e2e_v02/run_e2e.ps1 [-Tier <1|2|3|4|all>] [-StaticOnly] [-ReleaseDist] [-DllPath <path>]
```

### Flags

- `-Tier <1|2|3|4|all>`: Selects a specific tier or `all` (default: `all`).
- `-StaticOnly`: Runs PowerShell AST parsing across `tests_e2e_v02/**/*.ps1`, `flutter analyze` in `tests_e2e_v02/flutter_e2e`, Zero-GMS / zero-emoji / English-only hygiene checks, and per-tier test counting without executing runtime suites.
- `-ReleaseDist`: Opt-in flag enabling `T4-PS-01` release artifact verification against `dist/SHA256SUMS.txt` (skipped cleanly when omitted on clean checkouts).
- `-DllPath <path>`: Explicit path override for `privsuite_bridge.dll` (fails immediately if missing).

### DLL Resolution Precedence

1. `-DllPath` argument (if provided)
2. `PRIVSUITE_BRIDGE_DLL` environment variable (if set)
3. `app/privsuite_bridge.dll`
4. `target/release/privsuite_bridge.dll`
5. `target/debug/privsuite_bridge.dll`

### Policy

- Zero Google Mobile Services, ML Kit, Firebase, or Google Fonts dependencies.
- 100% English-only UI/test text and zero emojis.
