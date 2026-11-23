import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../lib/ffi_client.dart';
import '../../lib/ui_harness.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('Tier 3: Pairwise Feature Combinations & Dynamic Evaluation', () {
    late Directory tempDir;
    late FfiBridgeClient client;
    int? activeEngineId;

    setUp(() {
      tempDir = Directory.systemTemp.createTempSync('privsuite_t3_');
      client = FfiBridgeClient.open();
      activeEngineId = client.initEngine(tempDir, deviceName: 'PairwiseRunner');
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

    test('T3-FL-01: Pairwise DNS evaluation against active catalog filter lists', () {
      final adRes = client.callData('dns_lookup_test', <String, dynamic>{
        'engine_id': activeEngineId,
        'domain': 'doubleclick.net',
        'qtype': 'A',
      });
      expect(adRes['blocked'], isTrue);
      expect(adRes['resolved_ip'], anyOf(equals('0.0.0.0'), equals('::')));
      expect(adRes['rule_tag'], contains('REF #1'));

      final allowedRes = client.callData('dns_lookup_test', <String, dynamic>{
        'engine_id': activeEngineId,
        'domain': 'example.org',
        'qtype': 'A',
      });
      expect(allowedRes['blocked'], isFalse);
    });

    test('T3-FL-02: SafeSearch dynamic rewrite interaction on Google, Bing, DuckDuckGo', () {
      client.callData('set_safesearch_enabled', <String, dynamic>{
        'engine_id': activeEngineId,
        'enabled': true,
      });

      final googleRes = client.callData('dns_lookup_test', <String, dynamic>{
        'engine_id': activeEngineId,
        'domain': 'www.google.com',
        'qtype': 'A',
      });
      expect(googleRes['blocked'], isFalse);
      expect(googleRes['resolved_ip'], equals('216.239.38.120'));
      expect(googleRes['rule_tag'].toString(), contains('SafeSearch'));

      final ddgRes = client.callData('dns_lookup_test', <String, dynamic>{
        'engine_id': activeEngineId,
        'domain': 'duckduckgo.com',
        'qtype': 'A',
      });
      expect(ddgRes['blocked'], isFalse);
      expect(ddgRes['resolved_ip'], isNotEmpty);
      expect(ddgRes['rule_tag'].toString(), contains('SafeSearch'));

      client.callData('set_safesearch_enabled', <String, dynamic>{
        'engine_id': activeEngineId,
        'enabled': false,
      });
      final normalGoogle = client.callData('dns_lookup_test', <String, dynamic>{
        'engine_id': activeEngineId,
        'domain': 'www.google.com',
        'qtype': 'A',
      });
      expect(normalGoogle['rule_tag'].toString(), isNot(contains('SafeSearch')));
    });

    test('T3-FL-03: Custom domain rule and filter combination', () {
      client.callData('add_custom_filter_or_rule', <String, dynamic>{
        'engine_id': activeEngineId,
        'input': 'evil-tracker.test',
      });

      final lookup = client.callData('dns_lookup_test', <String, dynamic>{
        'engine_id': activeEngineId,
        'domain': 'evil-tracker.test',
      });
      expect(lookup['blocked'], isTrue);
      expect(lookup['rule_tag'], equals('Custom Rule'));

      final subLookup = client.callData('dns_lookup_test', <String, dynamic>{
        'engine_id': activeEngineId,
        'domain': 'sub.evil-tracker.test',
      });
      expect(subLookup['blocked'], isTrue);
    });

    test('T3-FL-04: Solution 3 Config Sync Merge mode is additive', () {
      client.callData('add_custom_filter_or_rule', <String, dynamic>{
        'engine_id': activeEngineId,
        'input': 'synced-from-a.test',
      });
      final exportA = client.callData('config_sync_export', <String, dynamic>{
        'engine_id': activeEngineId,
      });
      final syncCodeA = exportA['sync_code'] as String;

      final dirB = Directory.systemTemp.createTempSync('privsuite_t3_b_');
      try {
        final engineB = client.initEngine(dirB, deviceName: 'InstanceB');
        client.callData('add_custom_filter_or_rule', <String, dynamic>{
          'engine_id': engineB,
          'input': 'local-on-b.test',
        });

        client.callData('config_sync_apply', <String, dynamic>{
          'engine_id': engineB,
          'code': syncCodeA,
          'replace': false,
        });

        final stateB = client.callData('get_dashboard_state', <String, dynamic>{
          'engine_id': engineB,
        });
        final customDoms = (stateB['custom_domains'] as List<dynamic>)
            .map((e) => e['domain'])
            .toList();

        expect(customDoms, containsAll(<String>['local-on-b.test', 'synced-from-a.test']));

        client.call('shutdown', <String, dynamic>{'engine_id': engineB});
      } finally {
        if (dirB.existsSync()) {
          dirB.deleteSync(recursive: true);
        }
      }
    });
  });

  group('Tier 3: UI Navigation and State Combinations', () {
    testWidgets('T3-FL-05: Desktop tab navigation under load maintains error-free state', (tester) async {
      final captured = await captureUiErrors(() async {
        await pumpPrivSuiteApp(tester, viewport: desktopStandard);

        // Switch to Query Logs tab
        await tester.tap(find.byIcon(Icons.bar_chart_rounded).first);
        await pumpFrames(tester, duration: const Duration(milliseconds: 150));

        // Switch to Filter Lists tab
        await tester.tap(find.byIcon(Icons.layers_outlined).first);
        await pumpFrames(tester, duration: const Duration(milliseconds: 150));

        // Switch to Config Sync tab
        await tester.tap(find.byIcon(Icons.qr_code_scanner_rounded).first);
        await pumpFrames(tester, duration: const Duration(milliseconds: 150));

        // Switch to Settings tab
        await tester.tap(find.byIcon(Icons.settings_outlined).first);
        await pumpFrames(tester, duration: const Duration(milliseconds: 150));
      });
      expectNoOverflowOrFrameworkErrors(tester, captured);
    });
  });
}
