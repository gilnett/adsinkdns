import 'package:adsinkdns_app/main.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('PR 3: v0.3.0 Filter Engine & Desktop UI Baseline Contracts', () {
    testWidgets(
      'desktop Filter Lists tab renders catalog toggles, custom input field, and Add Filter action button',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(1280, 900);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.reset);

        await tester.pumpWidget(const AdSinkDnsApp());
        await tester.pump(const Duration(milliseconds: 200));

        await tester.tap(find.byKey(const Key('nav_pc_filters')));
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('toggle_ref_1')), findsOneWidget);
        expect(find.byKey(const Key('toggle_ref_2')), findsOneWidget);
        expect(find.byKey(const Key('custom_filter_input')), findsOneWidget);
        expect(find.byKey(const Key('add_custom_filter_btn')), findsOneWidget);

        // Entering a custom domain adds a new custom domain toggle cleanly
        await tester.enterText(
          find.byKey(const Key('custom_filter_input')),
          'contract-test.example',
        );
        await tester.tap(find.byKey(const Key('add_custom_filter_btn')));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('toggle_custom_domain_contract-test.example')),
          findsOneWidget,
        );
      },
      variant: const TargetPlatformVariant(<TargetPlatform>{TargetPlatform.windows}),
    );

    testWidgets(
      'desktop status strip renders all primary/secondary/danger action buttons and toggles server state',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(1280, 900);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.reset);

        await tester.pumpWidget(const AdSinkDnsApp());
        await tester.pump(const Duration(milliseconds: 200));

        expect(find.byKey(const Key('pc_system_dns_btn')), findsOneWidget);
        expect(find.byKey(const Key('pc_test_dns_block_btn')), findsOneWidget);
        expect(find.byKey(const Key('pc_toggle_server_btn')), findsOneWidget);

        await tester.tap(find.byKey(const Key('pc_toggle_server_btn')));
        await tester.pumpAndSettle();
        expect(find.text('Start Server'), findsOneWidget);

        await tester.tap(find.byKey(const Key('pc_toggle_server_btn')));
        await tester.pumpAndSettle();
        expect(find.text('Stop Server'), findsOneWidget);
      },
      variant: const TargetPlatformVariant(<TargetPlatform>{TargetPlatform.windows}),
    );

    testWidgets(
      'desktop Query Logs tab renders All, Blocked, and Allowed filter chips',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(1280, 900);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.reset);

        await tester.pumpWidget(const AdSinkDnsApp());
        await tester.pump(const Duration(milliseconds: 200));

        await tester.tap(find.byKey(const Key('nav_pc_logs')));
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('log_filter_all')), findsOneWidget);
        expect(find.byKey(const Key('log_filter_blocked')), findsOneWidget);
        expect(find.byKey(const Key('log_filter_allowed')), findsOneWidget);
      },
      variant: const TargetPlatformVariant(<TargetPlatform>{TargetPlatform.windows}),
    );
  });
}
