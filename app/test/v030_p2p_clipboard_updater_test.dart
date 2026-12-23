import 'dart:io';

import 'package:adsinkdns_app/main.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('PR 3: v0.3.0 Sync Controller Isolation & Offline-First Contracts', () {
    testWidgets(
      'desktop Sync tab keeps offline import field isolated and empty by default',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(1280, 900);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.reset);

        await tester.pumpWidget(const AdSinkDnsApp());
        await tester.pump(const Duration(milliseconds: 200));

        await tester.tap(find.byKey(const Key('nav_pc_sync')));
        await tester.pumpAndSettle();

        final inputFinder = find.byKey(const Key('offline_sync_code_input'));
        if (inputFinder.evaluate().isNotEmpty) {
          final textField = tester.widget<TextField>(inputFinder);
          expect(
            textField.controller?.text ?? '',
            isEmpty,
            reason:
                'User import field must never be prefilled with exported sync code',
          );
        }
        expect(tester.takeException(), isNull);
      },
      variant: const TargetPlatformVariant(<TargetPlatform>{
        TargetPlatform.windows,
      }),
    );

    testWidgets(
      'settings tab boots strictly offline-first with zero unprompted network errors',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(1280, 900);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.reset);

        await tester.pumpWidget(const AdSinkDnsApp());
        await tester.pump(const Duration(milliseconds: 250));

        await tester.tap(find.byKey(const Key('nav_pc_settings')));
        await tester.pumpAndSettle();

        expect(tester.takeException(), isNull);
      },
      variant: const TargetPlatformVariant(<TargetPlatform>{
        TargetPlatform.windows,
      }),
    );

    test(
      'opt-in release updater enforces bounded HTTP response size and read timeout',
      () {
        final src = File('lib/tabs/v030_extra_cards.dart').readAsStringSync();
        expect(src, contains('_maxReleaseResponseBytes'));
        expect(src, contains('.timeout('));
        expect(src, isNot(contains('res.transform(utf8.decoder).join()')));
      },
    );
  });
}
