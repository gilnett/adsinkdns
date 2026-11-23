import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

import '../../lib/ffi_client.dart';
import '../../lib/ui_harness.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('Tier 4: Release Hygiene, Zero-Emoji and English-Only AST', () {
    late Directory appLibDir;

    setUp(() {
      final cwd = Directory.current.path;
      appLibDir = Directory(
        cwd.contains('flutter_e2e')
            ? '../../app/lib'
            : 'app/lib',
      );
    });

    test('T4-FL-01: Zero-Emoji invariant across all Flutter UI source files', () {
      expect(appLibDir.existsSync(), isTrue);

      final dartFiles = appLibDir
          .listSync(recursive: true)
          .whereType<File>()
          .where((f) => f.path.endsWith('.dart'));

      final emojiRegex = RegExp(
        r'[\u{1F300}-\u{1F64F}\u{1F680}-\u{1F6FF}\u{2600}-\u{26FF}\u{2700}-\u{27BF}\u{1F900}-\u{1F9FF}\u{1F1E0}-\u{1F1FF}]',
        unicode: true,
      );

      for (final file in dartFiles) {
        final content = file.readAsStringSync();
        final matches = emojiRegex.allMatches(content);
        expect(
          matches.isEmpty,
          isTrue,
          reason: 'Disallowed emoji found in ${file.path}: '
              '${matches.map((m) => m.group(0)).join(', ')}',
        );
      }
    });

    test('T4-FL-02: Bounded query metrics and clean engine smoke cycle', () {
      final tempDir = Directory.systemTemp.createTempSync('privsuite_t4_smoke_');
      final client = FfiBridgeClient.open();
      try {
        final engineId = client.initEngine(tempDir, deviceName: 'T4SmokeEngine');

        // Run 25 test queries
        for (int i = 0; i < 25; i++) {
          client.callData('dns_lookup_test', <String, dynamic>{
            'engine_id': engineId,
            'domain': 'test-query-$i.example.com',
          });
        }

        final state = client.callData('get_dashboard_state', <String, dynamic>{
          'engine_id': engineId,
        });
        final totalQueries = state['total_queries'] as int;
        expect(totalQueries, equals(25));

        final recentLogs = state['recent_logs'] as List<dynamic>;
        expect(recentLogs.length, lessThanOrEqualTo(50));

        client.call('shutdown', <String, dynamic>{'engine_id': engineId});
      } finally {
        if (tempDir.existsSync()) {
          tempDir.deleteSync(recursive: true);
        }
      }
    });
  });

  group('Tier 4: UI Complete App Render Smoke', () {
    testWidgets('T4-FL-03: PrivSuiteApp renders cleanly without frame exceptions on standard desktop', (tester) async {
      final captured = await captureUiErrors(() async {
        await pumpPrivSuiteApp(tester, viewport: desktopStandard);
        await pumpFrames(tester, duration: const Duration(milliseconds: 300));
      });
      expectNoOverflowOrFrameworkErrors(tester, captured);
    });
  });
}
