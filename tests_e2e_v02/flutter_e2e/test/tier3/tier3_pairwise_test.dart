import 'dart:io';

import 'package:flutter/widgets.dart' show Key;
import 'package:flutter_test/flutter_test.dart';
import 'package:adsinkdns_v02_flutter_e2e/ffi_client.dart';
import 'package:adsinkdns_v02_flutter_e2e/ui_harness.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('Tier 3: Pairwise Feature Combinations & Dynamic Evaluation', () {
    late Directory tempDir;
    late FfiBridgeClient client;
    int? activeEngineId;

    setUp(() {
      activeEngineId = null;
      tempDir = FfiBridgeClient.createTempDataDir('adsinkdns_t3_');
      client = FfiBridgeClient.open();
      activeEngineId = client.initEngine(tempDir, deviceName: 'PairwiseRunner');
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

    test('T3-FL-01a: Active REF #1 catalog sinks blocked tracker domain to 0.0.0.0', () {
      // Act
      final adRes = client.callData('dns_lookup_test', <String, dynamic>{
        'engine_id': activeEngineId,
        'domain': 'doubleclick.net',
        'qtype': 'A',
      }) as Map<String, dynamic>;

      // Assert
      expect(adRes['blocked'], isTrue);
      expect(adRes['resolved_ip'], equals('0.0.0.0'));
      expect(adRes['rule_tag'].toString(), contains('REF #1'));
    });

    test('T3-FL-01b: Allowed non-listed domain resolves with Upstream Allowed tag', () {
      // Act
      final allowedRes = client.callData('dns_lookup_test', <String, dynamic>{
        'engine_id': activeEngineId,
        'domain': 'example.org',
        'qtype': 'A',
      }) as Map<String, dynamic>;

      // Assert
      expect(allowedRes['blocked'], isFalse);
      expect(allowedRes['rule_tag'], equals('Upstream Allowed'));
    });

    test('T3-FL-02a: SafeSearch rewrites Google query to forcesafesearch VIP and logs verdict', () {
      // Arrange
      client.callData('set_safesearch_enabled', <String, dynamic>{
        'engine_id': activeEngineId,
        'enabled': true,
      });

      // Act
      final googleRes = client.callData('dns_lookup_test', <String, dynamic>{
        'engine_id': activeEngineId,
        'domain': 'www.google.com',
        'qtype': 'A',
      }) as Map<String, dynamic>;
      final state = client.callData('get_dashboard_state', <String, dynamic>{
        'engine_id': activeEngineId,
      }) as Map<String, dynamic>;
      final recentLog = (state['recent_logs'] as List<dynamic>).first
          as Map<String, dynamic>;

      // Assert
      expect(googleRes['blocked'], isFalse);
      expect(googleRes['resolved_ip'], equals('216.239.38.120'));
      expect(googleRes['rule_tag'], equals('SafeSearch'));
      expect(recentLog['domain'], equals('www.google.com'));
      expect(recentLog['resolved_ip'], equals('216.239.38.120'));
      expect(recentLog['rule_tag'], equals('SafeSearch'));
    });

    test('T3-FL-02b: SafeSearch rewrites Bing query to strict.bing.com VIP and logs verdict', () {
      // Arrange
      client.callData('set_safesearch_enabled', <String, dynamic>{
        'engine_id': activeEngineId,
        'enabled': true,
      });

      // Act
      final bingRes = client.callData('dns_lookup_test', <String, dynamic>{
        'engine_id': activeEngineId,
        'domain': 'www.bing.com',
        'qtype': 'A',
      }) as Map<String, dynamic>;
      final state = client.callData('get_dashboard_state', <String, dynamic>{
        'engine_id': activeEngineId,
      }) as Map<String, dynamic>;
      final recentLog = (state['recent_logs'] as List<dynamic>).first
          as Map<String, dynamic>;

      // Assert
      expect(bingRes['blocked'], isFalse);
      expect(bingRes['resolved_ip'], equals('204.79.197.220'));
      expect(bingRes['rule_tag'], equals('SafeSearch'));
      expect(recentLog['domain'], equals('www.bing.com'));
      expect(recentLog['resolved_ip'], equals('204.79.197.220'));
      expect(recentLog['rule_tag'], equals('SafeSearch'));
    });

    test('T3-FL-02c: SafeSearch rewrites DuckDuckGo query to safe.duckduckgo.com VIP and logs verdict', () {
      // Arrange
      client.callData('set_safesearch_enabled', <String, dynamic>{
        'engine_id': activeEngineId,
        'enabled': true,
      });

      // Act
      final ddgRes = client.callData('dns_lookup_test', <String, dynamic>{
        'engine_id': activeEngineId,
        'domain': 'duckduckgo.com',
        'qtype': 'A',
      }) as Map<String, dynamic>;
      final state = client.callData('get_dashboard_state', <String, dynamic>{
        'engine_id': activeEngineId,
      }) as Map<String, dynamic>;
      final recentLog = (state['recent_logs'] as List<dynamic>).first
          as Map<String, dynamic>;

      // Assert
      expect(ddgRes['blocked'], isFalse);
      expect(ddgRes['resolved_ip'], equals('52.142.124.215'));
      expect(ddgRes['rule_tag'], equals('SafeSearch'));
      expect(recentLog['domain'], equals('duckduckgo.com'));
      expect(recentLog['resolved_ip'], equals('52.142.124.215'));
      expect(recentLog['rule_tag'], equals('SafeSearch'));
    });

    test('T3-FL-02d: Disabling SafeSearch restores Upstream Allowed resolution on Google', () {
      // Arrange
      client.callData('set_safesearch_enabled', <String, dynamic>{
        'engine_id': activeEngineId,
        'enabled': false,
      });

      // Act
      final normalGoogle = client.callData('dns_lookup_test', <String, dynamic>{
        'engine_id': activeEngineId,
        'domain': 'www.google.com',
        'qtype': 'A',
      }) as Map<String, dynamic>;
      final state = client.callData('get_dashboard_state', <String, dynamic>{
        'engine_id': activeEngineId,
      }) as Map<String, dynamic>;
      final recentLog = (state['recent_logs'] as List<dynamic>).first
          as Map<String, dynamic>;

      // Assert
      expect(normalGoogle['blocked'], isFalse);
      expect(normalGoogle['resolved_ip'], equals('140.82.121.4'));
      expect(normalGoogle['rule_tag'], equals('Upstream Allowed'));
      expect(recentLog['resolved_ip'], equals('140.82.121.4'));
      expect(recentLog['rule_tag'], equals('Upstream Allowed'));
    });

    test('T3-FL-03a: Custom domain rule blocks exact matching domain', () {
      // Arrange
      client.callData('add_custom_filter_or_rule', <String, dynamic>{
        'engine_id': activeEngineId,
        'input': 'evil-tracker.test',
      });

      // Act
      final lookup = client.callData('dns_lookup_test', <String, dynamic>{
        'engine_id': activeEngineId,
        'domain': 'evil-tracker.test',
      }) as Map<String, dynamic>;

      // Assert
      expect(lookup['blocked'], isTrue);
      expect(lookup['rule_tag'], equals('Custom Rule'));
    });

    test('T3-FL-03b: Custom domain rule blocks child subdomain wildcard match', () {
      // Arrange
      client.callData('add_custom_filter_or_rule', <String, dynamic>{
        'engine_id': activeEngineId,
        'input': 'evil-tracker.test',
      });

      // Act
      final subLookup = client.callData('dns_lookup_test', <String, dynamic>{
        'engine_id': activeEngineId,
        'domain': 'sub.evil-tracker.test',
      }) as Map<String, dynamic>;

      // Assert
      expect(subLookup['blocked'], isTrue);
      expect(subLookup['rule_tag'], equals('Custom Rule'));
    });

    test('T3-FL-04a: Config sync Merge mode preserves local B rules and re-enables A catalog', () {
      // Arrange
      client.callData('add_custom_filter_or_rule', <String, dynamic>{
        'engine_id': activeEngineId,
        'input': 'synced-from-a.test',
      });
      final exportA = client.callData('config_sync_export', <String, dynamic>{
        'engine_id': activeEngineId,
      }) as Map<String, dynamic>;
      final syncCodeA = exportA['sync_code'] as String;

      final dirB = FfiBridgeClient.createTempDataDir('adsinkdns_t3_b_');
      addTearDown(() => FfiBridgeClient.cleanupTempDataDir(dirB));
      final engineB = client.initEngine(dirB, deviceName: 'InstanceB');
      addTearDown(() => expect(client.shutdownEngine(engineB), isTrue));

      client.callData('add_custom_filter_or_rule', <String, dynamic>{
        'engine_id': engineB,
        'input': 'local-on-b.test',
      });
      client.callData('toggle_filter_list', <String, dynamic>{
        'engine_id': engineB,
        'id': 2,
        'enabled': false,
      });

      // Act
      final stateB = client.callData('config_sync_apply', <String, dynamic>{
        'engine_id': engineB,
        'code': syncCodeA,
        'mode': 'Merge',
      }) as Map<String, dynamic>;

      // Assert
      final customDoms = (stateB['custom_domains'] as List<dynamic>)
          .map((e) => e['domain'] as String)
          .toList();
      expect(
        customDoms,
        containsAll(<String>['local-on-b.test', 'synced-from-a.test']),
      );
      final catalogB = (stateB['filter_catalog'] as List<dynamic>)
          .cast<Map<String, dynamic>>();
      final ref2B = catalogB.firstWhere((e) => e['id'] == 2);
      expect(ref2B['enabled'], isTrue);
    });

    test('T3-FL-04b: Config sync Replace mode overwrites local B rules with A payload', () {
      // Arrange
      client.callData('add_custom_filter_or_rule', <String, dynamic>{
        'engine_id': activeEngineId,
        'input': 'synced-from-a.test',
      });
      final exportA = client.callData('config_sync_export', <String, dynamic>{
        'engine_id': activeEngineId,
      }) as Map<String, dynamic>;
      final syncCodeA = exportA['sync_code'] as String;

      final dirB = FfiBridgeClient.createTempDataDir('adsinkdns_t3_r_');
      addTearDown(() => FfiBridgeClient.cleanupTempDataDir(dirB));
      final engineB = client.initEngine(dirB, deviceName: 'InstanceBReplace');
      addTearDown(() => expect(client.shutdownEngine(engineB), isTrue));

      client.callData('add_custom_filter_or_rule', <String, dynamic>{
        'engine_id': engineB,
        'input': 'local-on-b.test',
      });

      // Act
      final stateB = client.callData('config_sync_apply', <String, dynamic>{
        'engine_id': engineB,
        'code': syncCodeA,
        'mode': 'Replace',
      }) as Map<String, dynamic>;

      // Assert
      final customDoms = (stateB['custom_domains'] as List<dynamic>)
          .map((e) => e['domain'] as String)
          .toList();
      expect(customDoms, equals(<String>['synced-from-a.test']));
      expect(customDoms, isNot(contains('local-on-b.test')));
    });
  });

  group('Tier 3: UI Navigation and State Combinations', () {
    testWidgets('T3-FL-05a: Desktop navigation switches from Console to Query Logs tab', (tester) async {
      // Arrange
      final captured = await captureUiErrors(() async {
        await pumpAdSinkDnsApp(tester, viewport: desktopStandard);

        // Act
        await tester.tap(find.byKey(const Key('nav_pc_logs')));
        await pumpFrames(tester, duration: const Duration(milliseconds: 150));
      });

      // Assert
      expectNoOverflowOrFrameworkErrors(tester, captured);
      expect(find.text('Full DNS Query Audit Log'), findsOneWidget);
      expect(find.byKey(const Key('log_filter_all')), findsOneWidget);
      expect(find.text('Live DNS Query Log'), findsNothing);
    });

    testWidgets('T3-FL-05b: Desktop navigation switches from Console to Filter Lists tab', (tester) async {
      // Arrange
      final captured = await captureUiErrors(() async {
        await pumpAdSinkDnsApp(tester, viewport: desktopStandard);

        // Act
        await tester.tap(find.byKey(const Key('nav_pc_filters')));
        await pumpFrames(tester, duration: const Duration(milliseconds: 150));
      });

      // Assert
      expectNoOverflowOrFrameworkErrors(tester, captured);
      expect(
        find.text('Built-in & Installable Filter Lists (Synced by Reference ID)'),
        findsOneWidget,
      );
      expect(find.byKey(const Key('custom_filter_input')), findsOneWidget);
      expect(find.text('Live DNS Query Log'), findsNothing);
    });

    testWidgets('T3-FL-05c: Desktop navigation switches from Console to Config Sync tab', (tester) async {
      // Arrange
      final captured = await captureUiErrors(() async {
        await pumpAdSinkDnsApp(tester, viewport: desktopStandard);

        // Act
        await tester.tap(find.byKey(const Key('nav_pc_sync')));
        await pumpFrames(tester, duration: const Duration(milliseconds: 150));
      });

      // Assert
      expectNoOverflowOrFrameworkErrors(tester, captured);
      expect(find.byKey(const Key('pc_qr_guarded_box')), findsOneWidget);
      await tester.tap(find.byKey(const Key('manual_offline_sync_tile')));
      await pumpFrames(tester, duration: const Duration(milliseconds: 100));
      expect(find.byKey(const Key('offline_sync_code_input')), findsOneWidget);
      expect(find.text('Live DNS Query Log'), findsNothing);
    });

    testWidgets('T3-FL-05d: Desktop navigation switches from Console to Settings tab', (tester) async {
      // Arrange
      final captured = await captureUiErrors(() async {
        await pumpAdSinkDnsApp(tester, viewport: desktopStandard);

        // Act
        await tester.tap(find.byKey(const Key('nav_pc_settings')));
        await pumpFrames(tester, duration: const Duration(milliseconds: 150));
      });

      // Assert
      expectNoOverflowOrFrameworkErrors(tester, captured);
      expect(find.text('Protection & Appearance Settings'), findsOneWidget);
      expect(find.byKey(const Key('setting_theme_card')), findsOneWidget);
      expect(find.text('Live DNS Query Log'), findsNothing);
    });
  });
}
