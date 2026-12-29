import 'dart:io';

import 'package:adsinkdns_app/main.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('PR 2: Windows Desktop UI, System DNS & Navigation Contracts', () {
    testWidgets(
      'desktop navigation switches cleanly across all 5 tabs without layout overflow',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(1280, 900);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.reset);

        await tester.pumpWidget(const AdSinkDnsApp());
        await tester.pump(const Duration(milliseconds: 200));

        for (final navKey in const <Key>[
          Key('nav_pc_logs'),
          Key('nav_pc_filters'),
          Key('nav_pc_sync'),
          Key('nav_pc_settings'),
          Key('nav_pc_dashboard'),
        ]) {
          final finder = find.byKey(navKey);
          expect(finder, findsOneWidget);
          await tester.tap(finder);
          await tester.pumpAndSettle();
          expect(tester.takeException(), isNull);
        }
      },
      variant: const TargetPlatformVariant(<TargetPlatform>{
        TargetPlatform.windows,
      }),
    );

    testWidgets(
      'desktop status strip action buttons expose pointer cursor and remain interactive',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(1280, 900);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.reset);

        await tester.pumpWidget(const AdSinkDnsApp());
        await tester.pump(const Duration(milliseconds: 200));

        for (final btnKey in const <Key>[
          Key('pc_system_dns_btn'),
          Key('pc_test_dns_block_btn'),
          Key('pc_toggle_server_btn'),
        ]) {
          final btnFinder = find.byKey(btnKey);
          expect(btnFinder, findsOneWidget);

          final cursorRegions = find.descendant(
            of: btnFinder,
            matching: find.byWidgetPredicate(
              (widget) =>
                  widget is MouseRegion &&
                  widget.cursor == SystemMouseCursors.click,
            ),
          );
          final ancestorCursorRegions = find.ancestor(
            of: btnFinder,
            matching: find.byWidgetPredicate(
              (widget) =>
                  widget is MouseRegion &&
                  widget.cursor == SystemMouseCursors.click,
            ),
          );
          expect(
            cursorRegions.evaluate().isNotEmpty ||
                ancestorCursorRegions.evaluate().isNotEmpty,
            isTrue,
            reason: 'Desktop action button $btnKey must expose click cursor',
          );
        }
      },
      variant: const TargetPlatformVariant(<TargetPlatform>{
        TargetPlatform.windows,
      }),
    );

    test(
      'Windows elevated DNS helper uses inline -EncodedCommand with zero temp .ps1 file',
      () {
        final mainDart = File('lib/main.dart').readAsStringSync();
        expect(mainDart, contains('-EncodedCommand'));
        expect(mainDart, isNot(contains('adsinkdns_dns_')));
        expect(mainDart, isNot(contains('.ps1')));
      },
    );

    test(
      'Windows system DNS routing uses strictly loopback (127.0.0.1 / ::1) with zero external fallback DNS',
      () {
        final mainDart = File('lib/main.dart').readAsStringSync();
        expect(
          mainDart,
          isNot(contains('1.1.1.1')),
          reason:
              'External secondary DNS (1.1.1.1) triggers Chromium DoH auto-upgrade and Windows failover bypass',
        );
        expect(mainDart, isNot(contains('1.0.0.1')));
        expect(mainDart, isNot(contains('8.8.8.8')));
        expect(mainDart, isNot(contains('8.8.4.4')));
        expect(mainDart, isNot(contains('9.9.9.9')));
        expect(
          mainDart,
          isNot(contains('index=2')),
          reason: 'No secondary external DNS server may be added via netsh',
        );

        final enableScript = buildWindowsSystemDnsScript(enable: true);
        expect(enableScript, contains("@('127.0.0.1','::1')"));
        expect(enableScript, contains('static 127.0.0.1 primary'));
        expect(enableScript, contains('static ::1 primary'));
        expect(enableScript, contains('Clear-DnsClientCache'));
        expect(enableScript, contains(r'System32\ipconfig.exe" /flushdns'));
        expect(enableScript, isNot(contains('1.1.1.1')));
        expect(enableScript, isNot(contains('index=2')));

        final disableScript = buildWindowsSystemDnsScript(enable: false);
        expect(disableScript, contains('-ResetServerAddresses'));
        expect(disableScript, contains('ipv4 set dnsservers'));
        expect(disableScript, contains('ipv6 set dnsservers'));
        expect(disableScript, contains('dhcp'));
        expect(disableScript, contains('Clear-DnsClientCache'));
        expect(disableScript, contains(r'System32\ipconfig.exe" /flushdns'));
      },
    );
  });
}
