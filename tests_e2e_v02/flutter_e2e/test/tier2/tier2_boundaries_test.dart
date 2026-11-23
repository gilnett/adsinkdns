import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

import '../../lib/ffi_client.dart';
import '../../lib/ui_harness.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('Tier 2: C-ABI FFI Boundary and Adversarial Rejection', () {
    late Directory tempDir;
    late FfiBridgeClient client;
    int? activeEngineId;

    setUp(() {
      tempDir = Directory.systemTemp.createTempSync('privsuite_t2_');
      client = FfiBridgeClient.open();
      activeEngineId = client.initEngine(tempDir, deviceName: 'BoundaryRunner');
    });

    tearDown(() {
      try {
        if (activeEngineId != null) {
          client.call('shutdown', <String, dynamic>{'engine_id': activeEngineId});
        }
      } catch (_) {}
      try {
        if (tempDir.existsSync()) {
          tempDir.deleteSync(recursive: true);
        }
      } catch (_) {}
    });

    test('T2-FL-01: Unknown action name returns structured error without crash', () {
      final res = client.call('non_existent_action_xyz', <String, dynamic>{
        'engine_id': activeEngineId,
      });
      expect(res['ok'], isFalse);
      expect(res['error_kind'], equals('MalformedPayload'));
      expect(res['error'], isNotNull);
    });

    test('T2-FL-02: Missing required arguments returns MalformedPayload error', () {
      final res = client.call('toggle_filter_list', <String, dynamic>{
        'engine_id': activeEngineId,
      });
      expect(res['ok'], isFalse);
      expect(res['error_kind'], equals('MalformedPayload'));
    });

    test('T2-FL-03: Rejects insecure plain HTTP custom filter list URL', () {
      final res = client.call('add_custom_filter_or_rule', <String, dynamic>{
        'engine_id': activeEngineId,
        'input': 'http://insecure-tracker-list.com/hosts.txt',
      });
      expect(res['ok'], isFalse);
      expect(res['error'].toString().toLowerCase(), contains('https'));
    });

    test('T2-FL-04: Rejects malformed URL credentials, zero ports and invalid authorities', () {
      for (final badUrl in <String>[
        'https://user:pass@evil.com/hosts.txt',
        'https://evil.com:0/hosts.txt',
        'https://evil.com/hosts list.txt',
        'https://',
      ]) {
        final res = client.call('add_custom_filter_or_rule', <String, dynamic>{
          'engine_id': activeEngineId,
          'input': badUrl,
        });
        expect(res['ok'], isFalse, reason: 'Expected rejection for $badUrl');
      }
    });

    test('T2-FL-05: Anti-quishing gate rejects tampered Ed25519 signature', () {
      final export = client.callData('config_sync_export', <String, dynamic>{
        'engine_id': activeEngineId,
      });
      final originalCode = export['sync_code'] as String;

      final tamperedCode = originalCode.substring(0, originalCode.length - 2) +
          (originalCode.endsWith('A') ? 'B' : 'A');

      final res = client.call('config_sync_inspect', <String, dynamic>{
        'engine_id': activeEngineId,
        'code': tamperedCode,
      });
      expect(res['ok'], isFalse);
      expect(
        res['error_kind'].toString(),
        anyOf(equals('InvalidSignature'), equals('MalformedPayload')),
      );
    });

    test('T2-FL-06: Anti-quishing gate rejects corrupt non-PS1 payload', () {
      final res = client.call('config_sync_inspect', <String, dynamic>{
        'engine_id': activeEngineId,
        'code': 'NOT_A_VALID_SYNC_CODE',
      });
      expect(res['ok'], isFalse);
      expect(res['error_kind'], equals('MalformedPayload'));
    });

    test('T2-FL-08: Empty and whitespace input string rejection', () {
      for (final emptyInput in <String>['', '   ', '\t\n']) {
        final res = client.call('add_custom_filter_or_rule', <String, dynamic>{
          'engine_id': activeEngineId,
          'input': emptyInput,
        });
        expect(res['ok'], isFalse, reason: 'Expected rejection for empty input');
      }
    });

    test('T2-FL-09: Rejects oversized domain exceeding RFC 1035 limit (255 chars)', () {
      final oversizedDomain = '${'a' * 250}.com';
      final res = client.call('add_custom_filter_or_rule', <String, dynamic>{
        'engine_id': activeEngineId,
        'input': oversizedDomain,
      });
      expect(res['ok'], isFalse);
    });

    test('T2-FL-11: FFI JSON payload overflow resistance (LM Studio P0 boundary)', () {
      // 100KB repetitive string in JSON payload to assert FFI bridge memory boundary stability
      final largeBuffer = 'test-boundary-' * 7500;
      final res = client.call('add_custom_filter_or_rule', <String, dynamic>{
        'engine_id': activeEngineId,
        'input': largeBuffer,
      });
      // Rust bridge must safely return an error without panicking or corrupting memory
      expect(res['ok'], isFalse);
    });
  });

  group('Tier 2: UI Viewport Boundary Assertions', () {
    testWidgets('T2-FL-07: Standard mobile screen (390x844) has zero layout overflow', (tester) async {
      final captured = await captureUiErrors(() async {
        await pumpPrivSuiteApp(tester, viewport: mobileStandard);
      });
      expectNoOverflowOrFrameworkErrors(tester, captured);
    });

    testWidgets('T2-FL-10: Extreme wide desktop screen (1920x1080) has zero layout overflow', (tester) async {
      final captured = await captureUiErrors(() async {
        await pumpPrivSuiteApp(tester, viewport: desktopWide);
      });
      expectNoOverflowOrFrameworkErrors(tester, captured);
    });
  });
}
