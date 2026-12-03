import 'dart:io';

import 'package:flutter/widgets.dart' show Key;
import 'package:flutter_test/flutter_test.dart';
import 'package:adsinkdns_v02_flutter_e2e/ffi_client.dart';
import 'package:adsinkdns_v02_flutter_e2e/ui_harness.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('Tier 4: Release Hygiene, Zero-Emoji and English-Only AST', () {
    test('T4-FL-01: Zero-Emoji invariant across all Flutter UI source files', () {
      // Arrange
      final repoRoot = resolveRepoRoot();
      final sep = Platform.pathSeparator;
      final appLibDir = Directory('${repoRoot.path}${sep}app${sep}lib');

      // Act
      final violations = findEmojiViolationsInDartTree(appLibDir);

      // Assert
      expect(
        violations,
        isEmpty,
        reason: 'Disallowed emoji found in app/lib: ${violations.join('; ')}',
      );
    });
  });

  group('Tier 4: Bounded Query Ring Buffer & Lifecycle', () {
    late Directory tempDir;
    late FfiBridgeClient client;
    int? activeEngineId;

    setUp(() {
      activeEngineId = null;
      tempDir = FfiBridgeClient.createTempDataDir('adsinkdns_t4_smoke_');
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

    test('T4-FL-02: Bounded recent DNS log ring buffer caps at 50 with FIFO eviction', () {
      // Arrange
      final engineId = client.initEngine(tempDir, deviceName: 'T4SmokeEngine');
      activeEngineId = engineId;

      // Act
      client.recordSequentialDnsQueries(engineId, count: 65);
      final state = client.callData('get_dashboard_state', <String, dynamic>{
        'engine_id': engineId,
      }) as Map<String, dynamic>;

      // Assert
      expect(state['total_queries'], equals(65));
      final recentLogs = (state['recent_logs'] as List<dynamic>)
          .cast<Map<String, dynamic>>();
      expect(recentLogs.length, equals(50));

      final domains = recentLogs.map((e) => e['domain'] as String).toList();
      expect(domains.first, equals('test-query-64.example.com'));
      expect(domains.last, equals('test-query-15.example.com'));
      expect(domains, isNot(contains('test-query-0.example.com')));
      expect(domains, isNot(contains('test-query-14.example.com')));
    });
  });

  group('Tier 4: UI Complete App Render Smoke', () {
    testWidgets('T4-FL-03: AdSinkDnsApp renders desktop console landmarks without frame errors', (tester) async {
      // Arrange & Act
      final captured = await captureUiErrors(() async {
        await pumpAdSinkDnsApp(tester, viewport: desktopStandard);
        await pumpFrames(tester, duration: const Duration(milliseconds: 300));
      });

      // Assert
      expectNoOverflowOrFrameworkErrors(tester, captured);
      expect(find.byKey(const Key('desktop_sidebar')), findsOneWidget);
      expect(
        find.textContaining('Personal DNS Server & Filter Console'),
        findsOneWidget,
      );
      expect(find.text('Live DNS Query Log'), findsOneWidget);
    });
  });
}
