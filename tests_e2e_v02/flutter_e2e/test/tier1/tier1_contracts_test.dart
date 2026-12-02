import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:privsuite_v02_flutter_e2e/ffi_client.dart';
import 'package:privsuite_v02_flutter_e2e/ui_harness.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('Tier 1: C-ABI FFI Contracts', () {
    late Directory tempDir;
    late FfiBridgeClient client;
    int? activeEngineId;

    setUp(() {
      activeEngineId = null;
      tempDir = FfiBridgeClient.createTempDataDir('privsuite_t1_');
      client = FfiBridgeClient.open();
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

    test('T1-FL-01: Engine init exposes default dashboard and 5 catalog lists', () {
      // Arrange
      final engineId = client.initEngine(tempDir, deviceName: 'E2E-Tier1');
      activeEngineId = engineId;

      // Act
      final state = client.callData('get_dashboard_state', <String, dynamic>{
        'engine_id': engineId,
      }) as Map<String, dynamic>;

      // Assert
      expect(engineId, greaterThanOrEqualTo(0));
      expect(state['shield_active'], isFalse);
      expect(state['lan_sync_enabled'], isFalse);
      expect(state['active_lists_count'], equals(4));
      expect(state['active_rules_count'], greaterThan(0));

      final catalog = (state['filter_catalog'] as List<dynamic>)
          .cast<Map<String, dynamic>>();
      expect(catalog.length, equals(5));
      expect(
        catalog.map((e) => e['id'] as int).toList(),
        equals(<int>[1, 2, 3, 4, 5]),
      );
    });

    test('T1-FL-02: Disabling REF #2 updates catalog enabled flag and active count', () {
      // Arrange
      final engineId = client.initEngine(tempDir);
      activeEngineId = engineId;
      final before = client.callData('get_dashboard_state', <String, dynamic>{
        'engine_id': engineId,
      }) as Map<String, dynamic>;
      final catalogBefore = (before['filter_catalog'] as List<dynamic>)
          .cast<Map<String, dynamic>>();
      final ref2Before = catalogBefore.firstWhere((e) => e['id'] == 2);
      expect(ref2Before['enabled'], isTrue);
      expect(before['active_lists_count'], equals(4));

      // Act
      final after = client.callData('toggle_filter_list', <String, dynamic>{
        'engine_id': engineId,
        'id': 2,
        'enabled': false,
      }) as Map<String, dynamic>;

      // Assert
      final catalogAfter = (after['filter_catalog'] as List<dynamic>)
          .cast<Map<String, dynamic>>();
      final ref2After = catalogAfter.firstWhere((e) => e['id'] == 2);
      expect(ref2After['enabled'], isFalse);
      expect(after['active_lists_count'], equals(3));
    });

    test('T1-FL-03a: Enabling LAN sync updates dashboard state and export endpoint', () {
      // Arrange
      final engineId = client.initEngine(tempDir);
      activeEngineId = engineId;

      // Act
      final updated = client.callData('set_lan_sync_enabled', <String, dynamic>{
        'engine_id': engineId,
        'enabled': true,
      }) as Map<String, dynamic>;
      final exported = client.callData('config_sync_export', <String, dynamic>{
        'engine_id': engineId,
      }) as Map<String, dynamic>;

      // Assert
      expect(updated['lan_sync_enabled'], isTrue);
      expect(exported['lan_ip'], isA<String>());
      expect((exported['lan_ip'] as String), isNotEmpty);
      expect(exported['lan_port'], isA<int>());
      expect((exported['lan_port'] as int), greaterThan(0));
    });

    test('T1-FL-03b: Disabling LAN sync clears exported LAN IP and port', () {
      // Arrange
      final engineId = client.initEngine(tempDir);
      activeEngineId = engineId;
      client.callData('set_lan_sync_enabled', <String, dynamic>{
        'engine_id': engineId,
        'enabled': true,
      });

      // Act
      final updated = client.callData('set_lan_sync_enabled', <String, dynamic>{
        'engine_id': engineId,
        'enabled': false,
      }) as Map<String, dynamic>;
      final exported = client.callData('config_sync_export', <String, dynamic>{
        'engine_id': engineId,
      }) as Map<String, dynamic>;

      // Assert
      expect(updated['lan_sync_enabled'], isFalse);
      expect(exported['lan_ip'], isNull);
      expect(exported['lan_port'], isNull);
    });

    test('T1-FL-04a: Config sync export produces PS1 short sync code', () {
      // Arrange
      final engineId = client.initEngine(tempDir, deviceName: 'ExportSync');
      activeEngineId = engineId;

      // Act
      final exported = client.callData('config_sync_export', <String, dynamic>{
        'engine_id': engineId,
      }) as Map<String, dynamic>;

      // Assert
      final syncCode = exported['sync_code'] as String?;
      expect(syncCode, isNotNull);
      expect(syncCode!.startsWith('PS1:'), isTrue);
      expect(syncCode.length, greaterThan(16));
    });

    test('T1-FL-04b: Config sync export produces signed JSON QR payload', () {
      // Arrange
      final engineId = client.initEngine(tempDir, deviceName: 'ExportQr');
      activeEngineId = engineId;

      // Act
      final exported = client.callData('config_sync_export', <String, dynamic>{
        'engine_id': engineId,
      }) as Map<String, dynamic>;

      // Assert
      final qrJson = exported['qr_json'] as String?;
      expect(qrJson, isNotNull);
      final decoded = jsonDecode(qrJson!) as Map<String, dynamic>;
      expect(decoded['dev_name'], equals('ExportQr'));
      expect((decoded['ed25519_pub'] as String).length, equals(64));
      expect((decoded['sig'] as String).length, equals(128));
    });

    test('T1-FL-07a: Config sync inspect verifies Ed25519 signature on qr_json', () {
      // Arrange
      final engineId = client.initEngine(tempDir, deviceName: 'SigVerifier');
      activeEngineId = engineId;
      final exported = client.callData('config_sync_export', <String, dynamic>{
        'engine_id': engineId,
      }) as Map<String, dynamic>;
      final qrJson = exported['qr_json'] as String;

      // Act
      final inspected = client.callData('config_sync_inspect', <String, dynamic>{
        'engine_id': engineId,
        'raw_payload': qrJson,
      }) as Map<String, dynamic>;

      // Assert
      expect(inspected['dev_name'], equals('SigVerifier'));
      expect(inspected['filter_ids'], equals(<int>[1, 2, 3, 4]));
      expect(inspected['lan_ip'], isNull);
    });

    test('T1-FL-07b: Config sync inspect verifies BLAKE3 MAC on PS1 sync_code', () {
      // Arrange
      final engineId = client.initEngine(tempDir, deviceName: 'MacVerifier');
      activeEngineId = engineId;
      final exported = client.callData('config_sync_export', <String, dynamic>{
        'engine_id': engineId,
      }) as Map<String, dynamic>;
      final syncCode = exported['sync_code'] as String;

      // Act
      final inspected = client.callData('config_sync_inspect', <String, dynamic>{
        'engine_id': engineId,
        'code': syncCode,
      }) as Map<String, dynamic>;

      // Assert
      expect(inspected['dev_name'], equals('MacVerifier'));
      expect(inspected['filter_ids'], equals(<int>[1, 2, 3, 4]));
      expect(inspected['lan_ip'], isNull);
    });

    test('T1-FL-08: Enabling REF #5 completes all five active catalog lists', () {
      // Arrange
      final engineId = client.initEngine(tempDir);
      activeEngineId = engineId;

      // Act
      final state = client.callData('toggle_filter_list', <String, dynamic>{
        'engine_id': engineId,
        'id': 5,
        'enabled': true,
      }) as Map<String, dynamic>;

      // Assert
      expect(state['active_lists_count'], equals(5));
      final catalog = (state['filter_catalog'] as List<dynamic>)
          .cast<Map<String, dynamic>>();
      expect(catalog.every((item) => item['enabled'] == true), isTrue);
    });
  });

  group('Tier 1: UI Viewport and Layout Contracts', () {
    testWidgets('T1-FL-05: Mobile viewport (< 720px) mounts bottom navigation bar', (tester) async {
      // Arrange & Act
      final captured = await captureUiErrors(() async {
        await pumpPrivSuiteApp(tester, viewport: mobileStandard);
      });

      // Assert
      expectNoOverflowOrFrameworkErrors(tester, captured);
      expect(find.byKey(const Key('mobile_bottom_pill_bar')), findsOneWidget);
      expect(find.byKey(const Key('desktop_sidebar')), findsNothing);
      expect(find.byIcon(Icons.shield_outlined), findsWidgets);
      expect(find.byIcon(Icons.dns_rounded), findsWidgets);
      expect(find.byIcon(Icons.layers_outlined), findsWidgets);
      expect(find.byIcon(Icons.qr_code_scanner_rounded), findsWidgets);
      expect(find.byIcon(Icons.settings_outlined), findsWidgets);
    });

    testWidgets('T1-FL-06: Desktop viewport (>= 720px) mounts collapsible sidebar', (tester) async {
      // Arrange & Act
      final captured = await captureUiErrors(() async {
        await pumpPrivSuiteApp(tester, viewport: desktopStandard);
      });

      // Assert
      expectNoOverflowOrFrameworkErrors(tester, captured);
      expect(find.byKey(const Key('desktop_sidebar')), findsOneWidget);
      expect(find.byKey(const Key('sidebar_collapse_btn')), findsOneWidget);
      expect(find.byKey(const Key('mobile_bottom_pill_bar')), findsNothing);
      expect(find.byIcon(Icons.shield_outlined), findsWidgets);
      expect(find.byIcon(Icons.keyboard_double_arrow_left_rounded), findsOneWidget);
    });

    testWidgets('T1-FL-09: Exact 719px boundary renders mobile layout without desktop sidebar', (tester) async {
      // Arrange & Act
      final captured = await captureUiErrors(() async {
        await pumpPrivSuiteApp(tester, viewport: mobileBoundary);
      });

      // Assert
      expectNoOverflowOrFrameworkErrors(tester, captured);
      expect(find.byKey(const Key('mobile_bottom_pill_bar')), findsOneWidget);
      expect(find.byKey(const Key('desktop_sidebar')), findsNothing);
      expect(find.byIcon(Icons.shield_outlined), findsWidgets);
      expect(find.byIcon(Icons.keyboard_double_arrow_left_rounded), findsNothing);
    });
  });
}
