# Contributing to PrivSuite

Thank you for your interest in contributing to **PrivSuite**. To maintain code quality, deterministic testing, and security invariants, please review these guidelines before opening an issue or pull request on [Codeberg](https://codeberg.org/gilnett/privsuite).

---

## 1. Engineering & Code Standards

- **Rust Core & Bridge (`core/`, `bridge/`)**:
  - Rust 2021 Edition.
  - Zero warnings under `cargo clippy --workspace --all-targets -- -D warnings`.
  - No raw `.unwrap()` in production code paths; propagate errors via `Result` or use documented `.expect("invariant: ...")`.
  - Avoid glob imports (`use ...::*;`) outside `#[cfg(test)]` modules.
- **Flutter Client (`app/`)**:
  - Single adaptive codebase supporting Android (`< 720px`) and Windows Desktop (`>= 720px`).
  - All widget and unit tests in `app/test/widget_test.dart` must pass via `flutter test`.
- **Privacy by Design**:
  - Never introduce telemetry, third-party analytics SDKs, or enabled-by-default background network listeners.

---

## 2. Pre-Submission Verification

Before submitting a pull request, run the full local test suite:

```powershell
# 1. Rust unit & integration tests (isolated single-threaded execution)
cargo test --workspace -- --test-threads=1

# 2. Rust static analysis
cargo clippy --workspace --all-targets -- -D warnings

# 3. Flutter widget & UI gating tests
Set-Location app
flutter test
```

---

## 3. Git Hygiene & Pull Requests

- **Atomic Changes**: Keep each pull request focused on a single feature or bugfix (`1 PR = 1 responsibility`).
- **Commit Titles**: Use conventional prefixes (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`) and keep commit titles under 72 characters.
- **Licensing**: By submitting a contribution to this repository, you agree that your contribution is licensed under the project's **`GPL-3.0-only`** license (see [LICENSE](LICENSE)).
