import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter/gestures.dart';
import 'package:flutter/material.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter_test/flutter_test.dart';

import 'helpers/design_system_helpers.dart';

void main() {
  group('PR #4.2: UI Design System & Touch Target Regulations', () {
    testWidgets(
      'T_DS_01a: mobile top bar renders exact 4 IconButtons meeting 40x40 minimum',
      (WidgetTester tester) async {
        // Arrange
        await pumpAdSinkDnsApp(tester, const Size(390, 844));

        // Act
        final iconButtons = find.byType(IconButton);

        // Assert
        expect(
          iconButtons,
          findsNWidgets(4),
          reason: 'Mobile top bar must render exactly 4 IconButton controls',
        );
        expectTargetAtLeast(
          tester,
          const Key('mob_top_home_btn'),
          minWidth: 40.0,
          minHeight: 40.0,
        );
        expectTargetAtLeast(
          tester,
          const Key('mob_top_filters_btn'),
          minWidth: 40.0,
          minHeight: 40.0,
        );
        expectTargetAtLeast(
          tester,
          const Key('mob_top_sync_btn'),
          minWidth: 40.0,
          minHeight: 40.0,
        );
        expectTargetAtLeast(
          tester,
          const Key('mob_top_logs_btn'),
          minWidth: 40.0,
          minHeight: 40.0,
        );
      },
    );

    testWidgets(
      'T_DS_01b: mobile hex_shield_button meets 120x120 minimum touch target',
      (WidgetTester tester) async {
        // Arrange
        await pumpAdSinkDnsApp(tester, const Size(390, 844));

        // Act & Assert
        expectTargetAtLeast(
          tester,
          const Key('hex_shield_button'),
          minWidth: 120.0,
          minHeight: 120.0,
        );
      },
    );

    testWidgets(
      'T_DS_01c: tapping hex_shield_button toggles Protected to Unprotected state',
      (WidgetTester tester) async {
        // Arrange
        await pumpAdSinkDnsApp(tester, const Size(390, 844));
        expect(find.text('Protected'), findsOneWidget);

        // Act
        await tester.tap(find.byKey(const Key('hex_shield_button')));
        await tester.pump();

        // Assert
        expect(find.text('Unprotected'), findsOneWidget);
        expect(find.text('Local DNS filtering is paused'), findsOneWidget);
        expect(find.text('Protected'), findsNothing);
      },
    );

    testWidgets(
      'T_DS_01d: mobile top IconButtons meet 40x40 minimum under shrinkWrap tap targets',
      (WidgetTester tester) async {
        // Arrange
        debugDefaultTargetPlatformOverride = TargetPlatform.windows;
        addTearDown(() => debugDefaultTargetPlatformOverride = null);
        await pumpAdSinkDnsApp(tester, const Size(390, 844));

        // Act & Assert
        expectTargetAtLeast(
          tester,
          const Key('mob_top_home_btn'),
          minWidth: 40.0,
          minHeight: 40.0,
        );
        expectTargetAtLeast(
          tester,
          const Key('mob_top_filters_btn'),
          minWidth: 40.0,
          minHeight: 40.0,
        );
        expectTargetAtLeast(
          tester,
          const Key('mob_top_sync_btn'),
          minWidth: 40.0,
          minHeight: 40.0,
        );
        expectTargetAtLeast(
          tester,
          const Key('mob_top_logs_btn'),
          minWidth: 40.0,
          minHeight: 40.0,
        );
      },
    );

    testWidgets(
      'T_DS_02a: expanded desktop sidebar targets meet 32x32 minimum',
      (WidgetTester tester) async {
        // Arrange
        await pumpAdSinkDnsApp(tester, const Size(1280, 900));

        // Act & Assert
        expect(find.text('DNS Console'), findsOneWidget);
        expectTargetAtLeast(
          tester,
          const Key('nav_pc_dashboard'),
          minWidth: 32.0,
          minHeight: 32.0,
        );
        expectTargetAtLeast(
          tester,
          const Key('nav_pc_logs'),
          minWidth: 32.0,
          minHeight: 32.0,
        );
        expectTargetAtLeast(
          tester,
          const Key('nav_pc_filters'),
          minWidth: 32.0,
          minHeight: 32.0,
        );
        expectTargetAtLeast(
          tester,
          const Key('nav_pc_sync'),
          minWidth: 32.0,
          minHeight: 32.0,
        );
        expectTargetAtLeast(
          tester,
          const Key('nav_pc_settings'),
          minWidth: 32.0,
          minHeight: 32.0,
        );
        expectTargetAtLeast(
          tester,
          const Key('sidebar_collapse_btn'),
          minWidth: 32.0,
          minHeight: 32.0,
        );
      },
    );

    testWidgets(
      'T_DS_02b: collapsed desktop sidebar hides labels and keeps all 6 targets at least 32x32',
      (WidgetTester tester) async {
        // Arrange
        await pumpAdSinkDnsApp(tester, const Size(1280, 900));

        // Act
        await tester.tap(find.byKey(const Key('sidebar_collapse_btn')));
        await tester.pump();

        // Assert
        expect(find.text('DNS Console'), findsNothing);
        expectTargetAtLeast(
          tester,
          const Key('nav_pc_dashboard'),
          minWidth: 32.0,
          minHeight: 32.0,
        );
        expectTargetAtLeast(
          tester,
          const Key('nav_pc_logs'),
          minWidth: 32.0,
          minHeight: 32.0,
        );
        expectTargetAtLeast(
          tester,
          const Key('nav_pc_filters'),
          minWidth: 32.0,
          minHeight: 32.0,
        );
        expectTargetAtLeast(
          tester,
          const Key('nav_pc_sync'),
          minWidth: 32.0,
          minHeight: 32.0,
        );
        expectTargetAtLeast(
          tester,
          const Key('nav_pc_settings'),
          minWidth: 32.0,
          minHeight: 32.0,
        );
        expectTargetAtLeast(
          tester,
          const Key('sidebar_collapse_btn'),
          minWidth: 32.0,
          minHeight: 32.0,
        );
      },
    );

    testWidgets(
      'T_DS_03a: narrow mobile 360x640 renders Home tab with zero Flutter errors',
      (WidgetTester tester) async {
        // Arrange
        // Act
        final errors = await captureAllFlutterErrors(
          () => pumpAdSinkDnsApp(tester, const Size(360, 640)),
        );

        // Assert
        expect(find.byKey(const Key('hex_shield_button')), findsOneWidget);
        expect(errors, isEmpty);
      },
    );

    testWidgets(
      'T_DS_03b_logs: narrow mobile 360x640 renders Logs tab with zero Flutter errors',
      (WidgetTester tester) async {
        // Arrange
        final errors = await captureAllFlutterErrors(() async {
          await pumpAdSinkDnsApp(tester, const Size(360, 640));

          // Act
          await tester.tap(find.byKey(const Key('nav_mob_logs')));
          await tester.pump();
        });

        // Assert
        expect(find.text('DNS Query Logs'), findsOneWidget);
        expect(errors, isEmpty);
      },
    );

    testWidgets(
      'T_DS_03b_filters: narrow mobile 360x640 renders Filters tab with zero Flutter errors',
      (WidgetTester tester) async {
        // Arrange
        final errors = await captureAllFlutterErrors(() async {
          await pumpAdSinkDnsApp(tester, const Size(360, 640));

          // Act
          await tester.tap(find.byKey(const Key('nav_mob_filters')));
          await tester.pump();
        });

        // Assert
        expect(find.text('Filter Setup'), findsOneWidget);
        expect(errors, isEmpty);
      },
    );

    testWidgets(
      'T_DS_03b_sync: narrow mobile 360x640 renders Sync tab with zero Flutter errors',
      (WidgetTester tester) async {
        // Arrange
        final errors = await captureAllFlutterErrors(() async {
          await pumpAdSinkDnsApp(tester, const Size(360, 640));

          // Act
          await tester.tap(find.byKey(const Key('nav_mob_sync')));
          await tester.pump();
        });

        // Assert
        expect(find.text('Config Sync'), findsOneWidget);
        expect(errors, isEmpty);
      },
    );

    testWidgets(
      'T_DS_03b_settings: narrow mobile 360x640 renders Settings tab with zero Flutter errors',
      (WidgetTester tester) async {
        // Arrange
        final errors = await captureAllFlutterErrors(() async {
          await pumpAdSinkDnsApp(tester, const Size(360, 640));

          // Act
          await tester.tap(find.byKey(const Key('nav_mob_settings')));
          await tester.pump();
        });

        // Assert
        expect(find.text('Settings'), findsOneWidget);
        expect(errors, isEmpty);
      },
    );

    testWidgets(
      'T_DS_03c: 719x700 viewport renders mobile layout with zero Flutter errors',
      (WidgetTester tester) async {
        // Arrange
        // Act
        final errors = await captureAllFlutterErrors(
          () => pumpAdSinkDnsApp(tester, const Size(719, 700)),
        );

        // Assert
        expect(find.byKey(const Key('mobile_bottom_pill_bar')), findsOneWidget);
        expect(find.byKey(const Key('desktop_sidebar')), findsNothing);
        expect(errors, isEmpty);
      },
    );

    testWidgets(
      'T_DS_03d_home: 720x700 viewport renders desktop Home layout with zero Flutter errors',
      (WidgetTester tester) async {
        // Arrange
        // Act
        final errors = await captureAllFlutterErrors(
          () => pumpAdSinkDnsApp(tester, const Size(720, 700)),
        );

        // Assert
        expect(find.byKey(const Key('desktop_sidebar')), findsOneWidget);
        expect(find.byKey(const Key('mobile_bottom_pill_bar')), findsNothing);
        expect(errors, isEmpty);
      },
    );

    testWidgets(
      'T_DS_03d_logs: 720x700 viewport renders desktop Logs tab with zero Flutter errors',
      (WidgetTester tester) async {
        // Arrange
        final errors = await captureAllFlutterErrors(() async {
          await pumpAdSinkDnsApp(tester, const Size(720, 700));

          // Act
          await tester.tap(find.byKey(const Key('nav_pc_logs')));
          await tester.pump();
        });

        // Assert
        expect(find.text('Full DNS Query Audit Log'), findsOneWidget);
        expect(errors, isEmpty);
      },
    );

    testWidgets(
      'T_DS_03d_filters: 720x700 viewport renders desktop Filters tab with zero Flutter errors',
      (WidgetTester tester) async {
        // Arrange
        final errors = await captureAllFlutterErrors(() async {
          await pumpAdSinkDnsApp(tester, const Size(720, 700));

          // Act
          await tester.tap(find.byKey(const Key('nav_pc_filters')));
          await tester.pump();
        });

        // Assert
        expect(
          find.text('Built-in & Installable Filter Lists (Synced by Reference ID)'),
          findsOneWidget,
        );
        expect(errors, isEmpty);
      },
    );

    testWidgets(
      'T_DS_03d_sync: 720x700 viewport renders desktop Sync tab with zero Flutter errors',
      (WidgetTester tester) async {
        // Arrange
        final errors = await captureAllFlutterErrors(() async {
          await pumpAdSinkDnsApp(tester, const Size(720, 700));

          // Act
          await tester.tap(find.byKey(const Key('nav_pc_sync')));
          await tester.pump();
        });

        // Assert
        expect(
          find.text('1. Wi-Fi Sync & Device Status'),
          findsOneWidget,
        );
        expect(errors, isEmpty);
      },
    );

    testWidgets(
      'T_DS_03d_settings: 720x700 viewport renders desktop Settings tab with zero Flutter errors',
      (WidgetTester tester) async {
        // Arrange
        final errors = await captureAllFlutterErrors(() async {
          await pumpAdSinkDnsApp(tester, const Size(720, 700));

          // Act
          await tester.tap(find.byKey(const Key('nav_pc_settings')));
          await tester.pump();
        });

        // Assert
        expect(find.text('Protection & Appearance Settings'), findsOneWidget);
        expect(errors, isEmpty);
      },
    );

    testWidgets(
      'T_DS_04a: mobile bottom pill renders all 5 tabs with expected IconData',
      (WidgetTester tester) async {
        // Arrange
        await pumpAdSinkDnsApp(tester, const Size(390, 844));

        // Act & Assert
        expectNavIcon(tester, const Key('nav_mob_home'), Icons.home_outlined);
        expectNavIcon(
          tester,
          const Key('nav_mob_logs'),
          Icons.bar_chart_rounded,
        );
        expectNavIcon(
          tester,
          const Key('nav_mob_filters'),
          Icons.layers_outlined,
        );
        expectNavIcon(
          tester,
          const Key('nav_mob_sync'),
          Icons.qr_code_scanner_rounded,
        );
        expectNavIcon(
          tester,
          const Key('nav_mob_settings'),
          Icons.settings_outlined,
        );
      },
    );

    testWidgets(
      'T_DS_04b: desktop sidebar renders all 5 tabs with identical IconData',
      (WidgetTester tester) async {
        // Arrange
        await pumpAdSinkDnsApp(tester, const Size(1280, 900));

        // Act & Assert
        expectNavIcon(
          tester,
          const Key('nav_pc_dashboard'),
          Icons.home_outlined,
        );
        expectNavIcon(
          tester,
          const Key('nav_pc_logs'),
          Icons.bar_chart_rounded,
        );
        expectNavIcon(
          tester,
          const Key('nav_pc_filters'),
          Icons.layers_outlined,
        );
        expectNavIcon(
          tester,
          const Key('nav_pc_sync'),
          Icons.qr_code_scanner_rounded,
        );
        expectNavIcon(
          tester,
          const Key('nav_pc_settings'),
          Icons.settings_outlined,
        );
      },
    );

    test(
      'T_DS_05a: all app/lib Dart sources contain zero emojis and zero French strings',
      () {
        // Arrange
        final libDir = resolveAppLibDir();

        // Act
        final violations = validateDirectoryDartHygiene(libDir);

        // Assert
        expect(
          violations,
          isEmpty,
          reason:
              'app/lib/**/*.dart must stay strictly English and free of emojis: $violations',
        );
      },
    );

    test(
      'T_DS_05b: source hygiene validator rejects sample emoji text',
      () {
        // Arrange
        const sampleSource = "const title = 'Shield \u{1F6E1}';";

        // Act
        final violations = validateDartSourceHygiene(
          sampleSource,
          filePath: 'sample_emoji.dart',
        );

        // Assert
        expect(violations, isNotEmpty);
        expect(violations.first.rule, equals('emoji'));
      },
    );

    test(
      'T_DS_05c_accented: source hygiene validator rejects sample accented French text',
      () {
        // Arrange
        const sampleSource = "const status = 'Bloqu\u{00E9} : tracker';";

        // Act
        final violations = validateDartSourceHygiene(
          sampleSource,
          filePath: 'sample_french_accented.dart',
        );

        // Assert
        expect(violations, isNotEmpty);
        expect(violations.first.rule, equals('french_diacritic'));
      },
    );

    test(
      'T_DS_05c_unaccented: source hygiene validator rejects sample unaccented French UI text',
      () {
        // Arrange
        const sampleSource = "const navLabel = 'Parametres reseau';";

        // Act
        final violations = validateDartSourceHygiene(
          sampleSource,
          filePath: 'sample_french_unaccented.dart',
        );

        // Assert
        expect(violations, isNotEmpty);
        expect(violations.first.rule, equals('french_lexicon'));
      },
    );

    test(
      'T_DS_05d: resolveAppLibDir resolves app/lib when CWD is parent directory',
      () {
        // Arrange
        final originalCwd = Directory.current;
        addTearDown(() => Directory.current = originalCwd);
        Directory.current = resolveAppLibDir().parent.parent;

        // Act
        final resolved = resolveAppLibDir();

        // Assert
        expect(resolved.existsSync(), isTrue);
        expect(
          File('${resolved.path}${Platform.pathSeparator}main.dart').existsSync(),
          isTrue,
        );
      },
    );
  });

  group('Windows Desktop Hover Cursor', () {
    testWidgets(
      'hovering interactive desktop buttons and toggles activates pointer cursor',
      (WidgetTester tester) async {
        debugDefaultTargetPlatformOverride = TargetPlatform.windows;
        addTearDown(() => debugDefaultTargetPlatformOverride = null);

        await pumpAdSinkDnsApp(tester, const Size(1280, 800));

        final gesture = await tester.createGesture(
          kind: PointerDeviceKind.mouse,
        );
        await gesture.addPointer(location: Offset.zero);
        addTearDown(gesture.removePointer);

        Future<void> expectClickCursorOnFinder(
          Finder finder,
          String label,
        ) async {
          expect(finder, findsOneWidget, reason: 'Expected $label to be visible');
          await tester.ensureVisible(finder);
          await tester.pump();
          await gesture.moveTo(tester.getCenter(finder));
          await tester.pump();
          expect(
            RendererBinding.instance.mouseTracker.debugDeviceActiveCursor(1),
            equals(SystemMouseCursors.click),
            reason: 'Hovering $label must show SystemMouseCursors.click',
          );
        }

        Future<void> expectClickCursorOn(Key key) =>
            expectClickCursorOnFinder(find.byKey(key), key.toString());

        // Status strip & sidebar controls (shield, primary/secondary/danger buttons, nav)
        await expectClickCursorOn(const Key('pc_mini_hex_toggle'));
        await expectClickCursorOn(const Key('pc_system_dns_btn'));
        await expectClickCursorOn(const Key('pc_test_dns_block_btn'));
        await expectClickCursorOn(const Key('pc_toggle_server_btn'));
        await expectClickCursorOn(const Key('sidebar_collapse_btn'));
        await expectClickCursorOn(const Key('nav_pc_dashboard'));
        await expectClickCursorOn(const Key('nav_pc_logs'));
        await expectClickCursorOn(const Key('nav_pc_filters'));
        await expectClickCursorOn(const Key('nav_pc_sync'));
        await expectClickCursorOn(const Key('nav_pc_settings'));

        // Query Logs tab: filter chips
        await tester.tap(find.byKey(const Key('nav_pc_logs')));
        await tester.pumpAndSettle();
        await expectClickCursorOn(const Key('log_filter_all'));
        await expectClickCursorOn(const Key('log_filter_blocked'));
        await expectClickCursorOn(const Key('log_filter_allowed'));

        // Filter Lists tab: pill toggles and primary action button (+ Add Filter)
        await tester.tap(find.byKey(const Key('nav_pc_filters')));
        await tester.pumpAndSettle();
        await expectClickCursorOn(const Key('add_custom_filter_btn'));
        await expectClickCursorOn(const Key('toggle_ref_1'));

        // Config Sync tab: manual/offline expandable tile
        await tester.tap(find.byKey(const Key('nav_pc_sync')));
        await tester.pumpAndSettle();
        await expectClickCursorOn(const Key('manual_offline_sync_tile'));

        // Settings tab: theme card, pill toggles, support links, and Material dialog buttons
        await tester.tap(find.byKey(const Key('nav_pc_settings')));
        await tester.pumpAndSettle();
        await expectClickCursorOn(const Key('setting_theme_card'));
        await expectClickCursorOn(const Key('setting_kill_switch_toggle'));
        final settingsScrollable = find.byType(Scrollable).first;
        await tester.scrollUntilVisible(
          find.byKey(const Key('donate_btn')),
          200,
          scrollable: settingsScrollable,
        );
        await tester.pumpAndSettle();
        await expectClickCursorOn(const Key('donate_btn'));
        await expectClickCursorOn(const Key('github_bug_btn'));
        await expectClickCursorOn(const Key('setting_reset_app_btn'));

        // Open Reset App dialog and verify Material TextButton + FilledButton cursors
        await tester.tap(find.byKey(const Key('setting_reset_app_btn')));
        await tester.pumpAndSettle();
        await expectClickCursorOnFinder(
          find.widgetWithText(TextButton, 'Cancel'),
          'Reset App Cancel TextButton',
        );
        await expectClickCursorOn(const Key('confirm_reset_app_btn'));
        await tester.tap(find.widgetWithText(TextButton, 'Cancel'));
        await tester.pumpAndSettle();
      },
    );
  });
}
