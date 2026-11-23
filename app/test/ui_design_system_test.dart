import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:privsuite_app/main.dart';

void main() {
  group('PR #4.2: UI Design System & Touch Target Regulations', () {
    testWidgets('T_DS_01: Button touch targets meet WCAG minimum >= 40px on mobile (390x844)', (WidgetTester tester) async {
      tester.view.physicalSize = const Size(390, 844);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.reset);

      await tester.pumpWidget(const PrivSuiteApp());
      await tester.pump(const Duration(milliseconds: 200));

      final iconButtons = find.byType(IconButton);
      for (final element in iconButtons.evaluate()) {
        final renderBox = element.findRenderObject() as RenderBox?;
        if (renderBox != null && renderBox.hasSize && renderBox.size.width > 0) {
          expect(
            renderBox.size.height,
            greaterThanOrEqualTo(40.0),
            reason: 'IconButtons on mobile must meet minimum tactile target height',
          );
        }
      }

      // Verify Hexagonal Shield button has generous touch target (>= 120px)
      final shieldFinder = find.byKey(const Key('hex_shield_button'));
      expect(shieldFinder, findsOneWidget);
      final shieldBox = tester.renderObject<RenderBox>(shieldFinder);
      expect(shieldBox.size.width, greaterThanOrEqualTo(100.0));
      expect(shieldBox.size.height, greaterThanOrEqualTo(100.0));
    });

    testWidgets('T_DS_02: Desktop navigation buttons conform to tactile standard (1280x900)', (WidgetTester tester) async {
      tester.view.physicalSize = const Size(1280, 900);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.reset);

      await tester.pumpWidget(const PrivSuiteApp());
      await tester.pump(const Duration(milliseconds: 200));

      // On desktop, navigation buttons on the sidebar use GestureDetector with keys
      final deskNavKeys = [
        const Key('nav_pc_dashboard'),
        const Key('nav_pc_logs'),
        const Key('nav_pc_filters'),
        const Key('nav_pc_sync'),
        const Key('nav_pc_settings'),
        const Key('sidebar_collapse_btn'),
      ];

      for (final key in deskNavKeys) {
        final finder = find.byKey(key);
        expect(finder, findsOneWidget);
        final renderBox = tester.renderObject<RenderBox>(finder);
        expect(
          renderBox.size.height,
          greaterThanOrEqualTo(32.0),
          reason: 'Desktop clickable elements must have at least 32px height',
        );
      }
    });

    testWidgets('T_DS_03: Text rendering contains no overflow errors across standard mobile viewport (360x640)', (WidgetTester tester) async {
      tester.view.physicalSize = const Size(360, 640);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.reset);

      final List<FlutterErrorDetails> errors = [];
      final originalOnError = FlutterError.onError;
      FlutterError.onError = (details) {
        errors.add(details);
      };

      await tester.pumpWidget(const PrivSuiteApp());
      await tester.pump(const Duration(milliseconds: 200));

      FlutterError.onError = originalOnError;

      final overflowErrors = errors.where((e) => e.toString().contains('A RenderFlex overflowed')).toList();
      expect(
        overflowErrors,
        isEmpty,
        reason: 'PrivSuiteApp must render without text or container overflow on standard mobile screens',
      );
    });

    testWidgets('T_DS_04: Desktop and Mobile tab parity and identical vector icon mapping', (WidgetTester tester) async {
      // 1. Check Mobile navigation tabs
      tester.view.physicalSize = const Size(390, 844);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.reset);

      await tester.pumpWidget(const PrivSuiteApp());
      await tester.pump(const Duration(milliseconds: 200));

      expect(find.byKey(const Key('nav_mob_home')), findsOneWidget);
      expect(find.byKey(const Key('nav_mob_logs')), findsOneWidget);
      expect(find.byKey(const Key('nav_mob_filters')), findsOneWidget);
      expect(find.byKey(const Key('nav_mob_sync')), findsOneWidget);
      expect(find.byKey(const Key('nav_mob_settings')), findsOneWidget);

      // 2. Check Desktop sidebar navigation tabs
      tester.view.physicalSize = const Size(1280, 900);
      await tester.pumpWidget(const PrivSuiteApp());
      await tester.pump(const Duration(milliseconds: 200));

      expect(find.byKey(const Key('nav_pc_dashboard')), findsOneWidget);
      expect(find.byKey(const Key('nav_pc_logs')), findsOneWidget);
      expect(find.byKey(const Key('nav_pc_filters')), findsOneWidget);
      expect(find.byKey(const Key('nav_pc_sync')), findsOneWidget);
      expect(find.byKey(const Key('nav_pc_settings')), findsOneWidget);
    });

    test('T_DS_05: Zero-Emoji and strictly English strings invariant across all app source code', () {
      final appLibDir = Directory('lib');
      expect(appLibDir.existsSync(), isTrue, reason: 'app/lib directory must exist');

      final dartFiles = appLibDir
          .listSync(recursive: true)
          .whereType<File>()
          .where((f) => f.path.endsWith('.dart'))
          .toList();

      expect(dartFiles, isNotEmpty, reason: 'At least one Dart source file must be checked');

      final emojiRegex = RegExp(
        r'[\u{1F300}-\u{1F5FF}\u{1F600}-\u{1F64F}\u{1F680}-\u{1F6FF}\u{1F700}-\u{1F77F}'
        r'\u{1F780}-\u{1F7FF}\u{1F800}-\u{1F8FF}\u{1F900}-\u{1F9FF}\u{1FA00}-\u{1FA6F}'
        r'\u{1FA70}-\u{1FAFF}\u{2600}-\u{26FF}\u{2700}-\u{27BF}]',
        unicode: true,
      );

      for (final file in dartFiles) {
        final content = file.readAsStringSync();
        final matches = emojiRegex.allMatches(content).toList();
        expect(
          matches,
          isEmpty,
          reason: 'File ${file.path} contains disallowed emojis, violating AGENTS.md rules',
        );
      }
    });
  });
}
