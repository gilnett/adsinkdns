import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../lib/ffi_client.dart';
import '../../lib/ui_harness.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('Tier 1: C-ABI FFI Contracts', () {
    late Directory tempDir;
    late FfiBridgeClient client;
    int? activeEngineId;

    setUp(() {
      tempDir = Directory.systemTemp.createTempSync('privsuite_t1_');
      client = FfiBridgeClient.open();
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

    test('T1-FL-01: Engine init, dashboard state contract and 5 catalog lists', () {
      final engineId = client.initEngine(tempDir, deviceName: 'E2E-Tier1');
      activeEngineId = engineId;
      expect(engineId, greaterThanOrEqualTo(0));

      final state = client.callData('get_dashboard_state', <String, dynamic>{
        'engine_id': engineId,
      });
      expect(state, isA<Map<String, dynamic>>());
      expect(state['shield_active'], isFalse);
      expect(state['lan_sync_enabled'], isFalse);

      final catalog = (state['filter_catalog'] as List<dynamic>)
          .cast<Map<String, dynamic>>();
      expect(catalog.length, equals(5));

      final ids = catalog.map((e) => e['id'] as int).toList();
      expect(ids, containsAll(<int>[1, 2, 3, 4, 5]));

      final activeRules = state['active_rules_count'] as int;
      expect(activeRules, greaterThan(0));
    });

    test('T1-FL-02: Filter catalog toggle contract mutates state cleanly', () {
      final engineId = client.initEngine(tempDir);
      activeEngineId = engineId;

      final before = client.callData('get_dashboard_state', <String, dynamic>{
        'engine_id': engineId,
      });
      final catalogBefore = (before['filter_catalog'] as List<dynamic>)
          .cast<Map<String, dynamic>>();
      final ref2Before = catalogBefore.firstWhere((e) => e['id'] == 2);
      final bool initialEnabled = ref2Before['enabled'] as bool;

      // Toggle REF #2 (id: 2)
      final toggleRes = client.callData('toggle_filter_list', <String, dynamic>{
        'engine_id': engineId,
        'id': 2,
        'enabled': !initialEnabled,
      });
      expect(toggleRes, isA<Map<String, dynamic>>());

      final after = client.callData('get_dashboard_state', <String, dynamic>{
        'engine_id': engineId,
      });
      final catalogAfter = (after['filter_catalog'] as List<dynamic>)
          .cast<Map<String, dynamic>>();
      final ref2After = catalogAfter.firstWhere((e) => e['id'] == 2);
      expect(ref2After['enabled'], equals(!initialEnabled));
    });

    test('T1-FL-03: LAN sync opt-in contract transitions without side-effects', () {
      final engineId = client.initEngine(tempDir);
      activeEngineId = engineId;

      client.callData('set_lan_sync_enabled', <String, dynamic>{
        'engine_id': engineId,
        'enabled': true,
      });
      var state = client.callData('get_dashboard_state', <String, dynamic>{
        'engine_id': engineId,
      });
      expect(state['lan_sync_enabled'], isTrue);

      client.callData('set_lan_sync_enabled', <String, dynamic>{
        'engine_id': engineId,
        'enabled': false,
      });
      state = client.callData('get_dashboard_state', <String, dynamic>{
        'engine_id': engineId,
      });
      expect(state['lan_sync_enabled'], isFalse);
    });

    test('T1-FL-04: Solution 3 Config Sync export contract generates PS1 payload', () {
      final engineId = client.initEngine(tempDir);
      activeEngineId = engineId;

      final export = client.callData('config_sync_export', <String, dynamic>{
        'engine_id': engineId,
      });
      expect(export, isA<Map<String, dynamic>>());

      final syncCode = export['sync_code'] as String?;
      expect(syncCode, isNotNull);
      expect(syncCode!.startsWith('PS1:'), isTrue);

      final qrJson = export['qr_json'] as String?;
      expect(qrJson, isNotNull);
      expect(qrJson!.contains('"dev_name"'), isTrue);
    });

    test('T1-FL-07: Config sync inspect verifies Ed25519 cryptographic signature', () {
      final engineId = client.initEngine(tempDir, deviceName: 'SigVerifier');
      activeEngineId = engineId;

      final export = client.callData('config_sync_export', <String, dynamic>{
        'engine_id': engineId,
      });
      final syncCode = export['sync_code'] as String;

      // Inspect using the engine's anti-quishing / Ed25519 signature verification gate
      final inspected = client.callData('config_sync_inspect', <String, dynamic>{
        'engine_id': engineId,
        'code': syncCode,
      });
      expect(inspected, isA<Map<String, dynamic>>());
      expect(inspected['dev_name'], equals('SigVerifier'));
      expect(inspected['filter_ids'], isA<List<dynamic>>());
    });

    test('T1-FL-08: Multi-filter catalog state consistency across all REF #1..#5', () {
      final engineId = client.initEngine(tempDir);
      activeEngineId = engineId;

      // Enable all 5 catalog lists
      for (int id = 1; id <= 5; id++) {
        client.callData('toggle_filter_list', <String, dynamic>{
          'engine_id': engineId,
          'id': id,
          'enabled': true,
        });
      }

      final state = client.callData('get_dashboard_state', <String, dynamic>{
        'engine_id': engineId,
      });
      expect(state['active_lists_count'], equals(5));

      final catalog = (state['filter_catalog'] as List<dynamic>)
          .cast<Map<String, dynamic>>();
      for (final item in catalog) {
        expect(item['enabled'], isTrue);
      }
    });
  });

  group('Tier 1: UI Viewport and Layout Contracts', () {
    testWidgets('T1-FL-05: Mobile viewport (< 720px) initial mount and navigation bar', (tester) async {
      final captured = await captureUiErrors(() async {
        await pumpPrivSuiteApp(tester, viewport: mobileStandard);
      });
      expectNoOverflowOrFrameworkErrors(tester, captured);

      expect(find.byIcon(Icons.shield_outlined), findsWidgets);
      expect(find.byIcon(Icons.dns_rounded), findsWidgets);
      expect(find.byIcon(Icons.layers_outlined), findsWidgets);
      expect(find.byIcon(Icons.qr_code_scanner_rounded), findsWidgets);
      expect(find.byIcon(Icons.settings_outlined), findsWidgets);
    });

    testWidgets('T1-FL-06: Desktop viewport (>= 720px) initial mount and collapsible sidebar', (tester) async {
      final captured = await captureUiErrors(() async {
        await pumpPrivSuiteApp(tester, viewport: desktopStandard);
      });
      expectNoOverflowOrFrameworkErrors(tester, captured);

      expect(find.byIcon(Icons.shield_outlined), findsWidgets);
      expect(find.byIcon(Icons.keyboard_double_arrow_left_rounded), findsWidgets);
    });

    testWidgets('T1-FL-09: Exact breakpoint boundary validation (719px mobile boundary)', (tester) async {
      // 719px boundary must render mobile navigation without overflow
      final captured = await captureUiErrors(() async {
        await pumpPrivSuiteApp(tester, viewport: mobileBoundary);
      });
      expectNoOverflowOrFrameworkErrors(tester, captured);

      expect(find.byIcon(Icons.shield_outlined), findsWidgets);
      expect(find.byIcon(Icons.keyboard_double_arrow_left_rounded), findsNothing);
    });
  });
}
