## Summary
<!-- Briefly describe what this pull request changes and why. Use a conventional title prefix: feat:, fix:, perf:, docs:, test:, refactor:, chore:, ci: -->

## Verification
- [ ] Branch is up to date with the latest `main` and self-contained (no dependency on unmerged PRs)
- [ ] Unit tests are in separate test files and written before the implementation code in this PR (or this is a standalone `test:` PR on `main`)
- [ ] `cargo test --workspace -- --test-threads=1`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `flutter analyze` and `flutter test` (if `app/` was modified)
- [ ] `.\gradlew.bat testDebugUnitTest` (if `app/android/` was modified)
- [ ] `flutter build windows --debug` (if `app/windows/` C++ files were modified)

---

- [ ] I confirm that my contribution respects and is licensed under **GPL-3.0-only** ([LICENSE](../LICENSE))
- [ ] No AI assistance was used in this PR
- [ ] AI-assisted additions are cited in the summary above (no need to disclose which AI model or tool was used)
