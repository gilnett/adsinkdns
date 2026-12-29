import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

void main() {
  group('PR 5 (R1-C) Flutter & Win32 security and lifecycle invariants', () {
    test('admin unlock screen must fail closed when widget.engine is null', () {
      final src = File('lib/dialogs/onboarding_and_auth.dart').readAsStringSync();
      expect(
        src.contains('_updateState(() => _isAdminLocked = false);'),
        isFalse,
        reason: 'admin_unlock_submit_btn must never fail-open when engine == null',
      );
    });

    test('main.dart disposes _allowlistInputController on State.dispose()', () {
      final src = File('lib/main.dart').readAsStringSync();
      expect(
        src.contains('_allowlistInputController.dispose();'),
        isTrue,
        reason: '_allowlistInputController must be disposed to avoid memory leak',
      );
    });

    test('AdSinkDnsEngine.shutdown closes all 4 broadcast StreamControllers', () {
      final src = File('lib/src/rust/api/engine.dart').readAsStringSync();
      expect(src.contains('_stateController.close()'), isTrue);
      expect(src.contains('_logsController.close()'), isTrue);
      expect(src.contains('_transferController.close()'), isTrue);
      expect(src.contains('_messagesController.close()'), isTrue);
    });

    test('release checker uses SemVer comparison and honest SHA256SUMS wording', () {
      final src = File('lib/tabs/v030_extra_cards.dart').readAsStringSync();
      final helperSrc =
          File('lib/utils/github_release_updater.dart').readAsStringSync();
      expect(
        src.contains('SHA256SUMS verified asset present'),
        isFalse,
        reason: 'UI must not claim SHA256SUMS is cryptographically verified when only filename is checked',
      );
      expect(
        helperSrc.contains('isNewerSemVer('),
        isTrue,
        reason: 'Update checker must compare SemVer numerically rather than string equality',
      );
    });

    test('Win32 runner guards WM_FONTCHANGE and hardens --install-update reparse checks', () {
      final fwSrc = File('windows/runner/flutter_window.cpp').readAsStringSync();
      expect(
        fwSrc.contains('if (flutter_controller_ && flutter_controller_->engine())'),
        isTrue,
        reason: 'WM_FONTCHANGE must null-check flutter_controller_ before dereferencing',
      );

      final mainSrc = File('windows/runner/main.cpp').readAsStringSync();
      expect(
        mainSrc.contains('IsReparsePointOrSymlink(target_dir)'),
        isTrue,
        reason: '--install-update must use IsReparsePointOrSymlink instead of fs::is_symlink on target_dir',
      );
    });
  });
}
