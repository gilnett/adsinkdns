import 'dart:io';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('Background LAN Sync, Win32 Fallback & Offline Peers Contracts', () {
    test('Windows runner supports --startup background launch flag', () {
      final mainCpp = File('windows/runner/main.cpp');
      expect(mainCpp.existsSync(), isTrue);
      final src = mainCpp.readAsStringSync();
      expect(
        src.contains('--startup'),
        isTrue,
        reason: 'Windows runner must support --startup for background systray launch',
      );
      if (src.contains('RunInstallUpdateHandoff')) {
        expect(
          src.contains('open_in_background'),
          isTrue,
          reason:
              'Win32 self-update handoff must fall back to open_in_background when no active window exists',
        );
        expect(
          src.contains('adsinkdns_runtime') && src.contains('v02_config.json'),
          isTrue,
          reason:
              'Win32 self-update handoff must read open_in_background from adsinkdns_runtime/v02_config.json',
        );
      }
    });
  });
}
