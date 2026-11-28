import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:privsuite_v02_flutter_e2e/ffi_client.dart';
import 'package:privsuite_v02_flutter_e2e/ui_harness.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('Tier 2: C-ABI FFI Boundary and Adversarial Rejection', () {
    late Directory tempDir;
    late FfiBridgeClient client;
    int? activeEngineId;

    setUp(() {
      activeEngineId = null;
      tempDir = FfiBridgeClient.createTempDataDir('privsuite_t2_');
      client = FfiBridgeClient.open();
      activeEngineId = client.initEngine(tempDir, deviceName: 'BoundaryRunner');
    });

    tearDown(() {
      try {
        if (activeEngineId != null) {
          expect(client.shutdownEngine(activeEngineId!), isTrue);
        }
      } finally {
        FfiBridgeClient.cleanupTempDataDir(tempDir);
      }
    });

    test('T2-FL-01: Unknown action name returns MalformedPayload error', () {
      // Act
      final res = client.call('non_existent_action_xyz', <String, dynamic>{
        'engine_id': activeEngineId,
      });

      // Assert
      expect(res['ok'], isFalse);
      expect(res['error_kind'], equals('MalformedPayload'));
      expect(res['error'], isNotNull);
    });

    test('T2-FL-02: Missing required arguments returns MalformedPayload error', () {
      // Act
      final res = client.call('toggle_filter_list', <String, dynamic>{
        'engine_id': activeEngineId,
      });

      // Assert
      expect(res['ok'], isFalse);
      expect(res['error_kind'], equals('MalformedPayload'));
    });

    test('T2-FL-03: Rejects plain HTTP custom filter list URL with MalformedPayload', () {
      // Act
      final res = client.call('add_custom_filter_or_rule', <String, dynamic>{
        'engine_id': activeEngineId,
        'input': 'http://insecure-tracker-list.com/hosts.txt',
      });

      // Assert
      expect(res['ok'], isFalse);
      expect(res['error_kind'], equals('MalformedPayload'));
      expect(res['error'].toString().toLowerCase(), contains('https'));
    });

    test('T2-FL-04a: Rejects filter URL containing embedded userinfo credentials', () {
      // Act
      final res = client.call('add_custom_filter_or_rule', <String, dynamic>{
        'engine_id': activeEngineId,
        'input': 'https://user:pass@evil.com/hosts.txt',
      });

      // Assert
      expect(res['ok'], isFalse);
      expect(res['error_kind'], equals('MalformedPayload'));
    });

    test('T2-FL-04b: Rejects filter URL with zero port', () {
      // Act
      final res = client.call('add_custom_filter_or_rule', <String, dynamic>{
        'engine_id': activeEngineId,
        'input': 'https://evil.com:0/hosts.txt',
      });

      // Assert
      expect(res['ok'], isFalse);
      expect(res['error_kind'], equals('MalformedPayload'));
    });

    test('T2-FL-04c: Rejects filter URL containing whitespace in path', () {
      // Act
      final res = client.call('add_custom_filter_or_rule', <String, dynamic>{
        'engine_id': activeEngineId,
        'input': 'https://evil.com/hosts list.txt',
      });

      // Assert
      expect(res['ok'], isFalse);
      expect(res['error_kind'], equals('MalformedPayload'));
    });

    test('T2-FL-04d: Rejects filter URL with empty authority', () {
      // Act
      final res = client.call('add_custom_filter_or_rule', <String, dynamic>{
        'engine_id': activeEngineId,
        'input': 'https://',
      });

      // Assert
      expect(res['ok'], isFalse);
      expect(res['error_kind'], equals('MalformedPayload'));
    });

    test('T2-FL-05a: Anti-quishing gate returns Crypto on tampered qr_json Ed25519 signature', () {
      // Arrange
      final exported = client.callData('config_sync_export', <String, dynamic>{
        'engine_id': activeEngineId,
      }) as Map<String, dynamic>;
      final tamperedQrJson = client.tamperQrJsonField(
        exported['qr_json'] as String,
      );

      // Act
      final res = client.call('config_sync_inspect', <String, dynamic>{
        'engine_id': activeEngineId,
        'raw_payload': tamperedQrJson,
      });

      // Assert
      expect(res['ok'], isFalse);
      expect(res['error_kind'], equals('Crypto'));
    });

    test('T2-FL-05b: Anti-quishing gate returns Crypto on length-preserving PS1 MAC tamper', () {
      // Arrange
      final exported = client.callData('config_sync_export', <String, dynamic>{
        'engine_id': activeEngineId,
      }) as Map<String, dynamic>;
      final tamperedCode = client.tamperShortSyncCodeMac(
        exported['sync_code'] as String,
      );

      // Act
      final res = client.call('config_sync_inspect', <String, dynamic>{
        'engine_id': activeEngineId,
        'code': tamperedCode,
      });

      // Assert
      expect(res['ok'], isFalse);
      expect(res['error_kind'], equals('Crypto'));
    });

    test('T2-FL-05c: Anti-quishing gate returns MalformedPayload on truncated PS1 sync code', () {
      // Arrange
      final exported = client.callData('config_sync_export', <String, dynamic>{
        'engine_id': activeEngineId,
      }) as Map<String, dynamic>;
      final originalCode = exported['sync_code'] as String;
      final truncatedCode = originalCode.substring(0, originalCode.length - 1);

      // Act
      final res = client.call('config_sync_inspect', <String, dynamic>{
        'engine_id': activeEngineId,
        'code': truncatedCode,
      });

      // Assert
      expect(res['ok'], isFalse);
      expect(res['error_kind'], equals('MalformedPayload'));
    });

    test('T2-FL-06: Anti-quishing gate rejects corrupt non-PS1 payload', () {
      // Act
      final res = client.call('config_sync_inspect', <String, dynamic>{
        'engine_id': activeEngineId,
        'code': 'NOT_A_VALID_SYNC_CODE',
      });

      // Assert
      expect(res['ok'], isFalse);
      expect(res['error_kind'], equals('MalformedPayload'));
    });

    test('T2-FL-08a: Rejects empty custom filter or domain input', () {
      // Act
      final res = client.call('add_custom_filter_or_rule', <String, dynamic>{
        'engine_id': activeEngineId,
        'input': '',
      });

      // Assert
      expect(res['ok'], isFalse);
      expect(res['error_kind'], equals('MalformedPayload'));
    });

    test('T2-FL-08b: Rejects whitespace-only custom filter or domain input', () {
      // Act
      final res = client.call('add_custom_filter_or_rule', <String, dynamic>{
        'engine_id': activeEngineId,
        'input': '\t \n',
      });

      // Assert
      expect(res['ok'], isFalse);
      expect(res['error_kind'], equals('MalformedPayload'));
    });

    test('T2-FL-09: Rejects oversized domain exceeding RFC 1035 limit (255 chars)', () {
      // Arrange
      final oversizedDomain = '${'a' * 250}.com';

      // Act
      final res = client.call('add_custom_filter_or_rule', <String, dynamic>{
        'engine_id': activeEngineId,
        'input': oversizedDomain,
      });

      // Assert
      expect(res['ok'], isFalse);
      expect(res['error_kind'], equals('MalformedPayload'));
    });

    test('T2-FL-11: Rejects 100KB FFI rule payload cleanly without panic', () {
      // Arrange
      final largeBuffer = 'test-boundary-' * 7500;

      // Act
      final res = client.call('add_custom_filter_or_rule', <String, dynamic>{
        'engine_id': activeEngineId,
        'input': largeBuffer,
      });

      // Assert
      expect(res['ok'], isFalse);
      expect(res['error_kind'], equals('MalformedPayload'));
    });
  });

  group('Tier 2: UI Viewport Boundary Assertions', () {
    testWidgets('T2-FL-07: Standard mobile screen (390x844) has zero layout overflow', (tester) async {
      // Arrange & Act
      final captured = await captureUiErrors(() async {
        await pumpPrivSuiteApp(tester, viewport: mobileStandard);
      });

      // Assert
      expectNoOverflowOrFrameworkErrors(tester, captured);
    });

    testWidgets('T2-FL-10: Extreme wide desktop screen (1920x1080) has zero layout overflow', (tester) async {
      // Arrange & Act
      final captured = await captureUiErrors(() async {
        await pumpPrivSuiteApp(tester, viewport: desktopWide);
      });

      // Assert
      expectNoOverflowOrFrameworkErrors(tester, captured);
    });
  });
}
