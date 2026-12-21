import 'package:adsinkdns_app/main.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('Allowlist & Blacklist Filter Lists Baseline Contracts', () {
    testWidgets(
      'desktop Filter Lists and Query Logs tabs render cleanly without exceptions',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(1280, 900);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.reset);

        await tester.pumpWidget(const AdSinkDnsApp());
        await tester.pump(const Duration(milliseconds: 200));

        await tester.tap(find.byKey(const Key('nav_pc_filters')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('custom_filter_input')), findsOneWidget);
        expect(find.byKey(const Key('add_custom_filter_btn')), findsOneWidget);
        expect(tester.takeException(), isNull);

        await tester.tap(find.byKey(const Key('nav_pc_logs')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('log_filter_blocked')), findsOneWidget);
        expect(tester.takeException(), isNull);
      },
      variant: const TargetPlatformVariant(<TargetPlatform>{
        TargetPlatform.windows,
      }),
    );
  });
}
