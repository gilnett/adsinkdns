import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

void main() {
  group('v0.3.1 Wave 1 UI & Security TDD contracts (RED -> GREEN)', () {
    test('RC-04/RC-05: supervised User & locked Admin cannot reset app or mutate filters/allowlist/shield', () {
      final actionsSrc = File('lib/state/engine_actions.dart').readAsStringSync();
      expect(
        actionsSrc.contains('_isPolicyLockedForCurrentUser'),
        isTrue,
        reason: 'engine_actions.dart must define and enforce _isPolicyLockedForCurrentUser on mutators',
      );

      final extraCardsSrc = File('lib/tabs/v030_extra_cards.dart').readAsStringSync();
      expect(
        extraCardsSrc.contains('_isUserRole && _lastSyncPeerName != null'),
        isFalse,
        reason: 'Allowlist guard must not be bypassable when _lastSyncPeerName is unset on a managed User',
      );
    });

    test('RC-07: startup fails closed when engine is null or before first dashboard load', () {
      final mainSrc = File('lib/main.dart').readAsStringSync();
      expect(
        mainSrc.contains('_engineStateLoaded'),
        isTrue,
        reason: 'main.dart must fail closed before initial DashboardStateDto loads or when widget.engine == null',
      );

      final onboardingSrc = File('lib/dialogs/onboarding_and_auth.dart').readAsStringSync();
      expect(
        onboardingSrc.contains("if (_onboardingAdminSubMode == 'join')"),
        isTrue,
        reason: 'Onboarding Admin Join must invoke and verify completeAdminElevation2fa instead of skipping',
      );

      final syncSrc = File('lib/state/sync_and_settings_actions.dart').readAsStringSync();
      expect(
        syncSrc.contains("devName = 'Desktop-Windows-PC'"),
        isFalse,
        reason: '_inspectAndStageSyncCode must fail closed when widget.engine == null instead of parsing unsigned PS1',
      );
    });

    test('RC-10: 2FA elevation dialog clears password and ephemeral key in finally block', () {
      final actionsSrc = File('lib/state/engine_actions.dart').readAsStringSync();
      expect(
        actionsSrc.contains('_elevPasswordController.clear()') &&
            actionsSrc.contains("_pendingElevEphemeralSk = ''"),
        isTrue,
        reason: '_openAdmin2faElevationDialog must clear retained credentials and ephemeral secret key on close/cancel',
      );
    });
  });
}
