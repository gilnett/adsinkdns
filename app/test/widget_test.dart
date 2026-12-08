import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:adsinkdns_app/main.dart';

void main() {
  testWidgets(
      '1. Mobile (< 720px) Hexagonal Shield button, 4 satellite chips, and topbar buttons work 1-by-1',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(390, 844);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);

    await tester.pumpWidget(const AdSinkDnsApp());
    await tester.pump(const Duration(milliseconds: 200));

    // Verify initial Protected state
    expect(find.text('Protected'), findsOneWidget);
    expect(
      find.text('Your device is protected from ads & trackers'),
      findsOneWidget,
    );
    expect(find.text('485'), findsOneWidget);
    expect(find.text('142'), findsOneWidget);

    // Tap Hexagonal Shield -> Unprotected
    await tester.tap(find.byKey(const Key('hex_shield_button')));
    await tester.pump();
    expect(find.text('Unprotected'), findsOneWidget);
    expect(find.text('Local DNS filtering is paused'), findsOneWidget);

    // While Unprotected, navigating to Logs and tapping Test Block must NOT increment counters
    await tester.tap(find.byKey(const Key('nav_mob_logs')));
    await tester.pump();
    await tester.tap(find.byKey(const Key('mob_test_block_btn')));
    await tester.pump();
    await tester.tap(find.byKey(const Key('nav_mob_home')));
    await tester.pump();
    expect(find.text('485'), findsOneWidget);
    expect(find.text('142'), findsOneWidget);

    // Tap Hexagonal Shield -> Protected again
    await tester.tap(find.byKey(const Key('hex_shield_button')));
    await tester.pump();
    expect(find.text('Protected'), findsOneWidget);

    // Test Satellite Chip 1 (DNS -> Query Logs) & Test Block increments counters
    await tester.tap(find.byKey(const Key('chip_dns')));
    await tester.pump();
    expect(find.text('DNS Query Logs'), findsOneWidget);
    await tester.tap(find.byKey(const Key('mob_test_block_btn')));
    await tester.pump();

    // Return via TopBar Home button and verify counters incremented (486 / 143)
    await tester.tap(find.byKey(const Key('mob_top_home_btn')));
    await tester.pump();
    expect(find.text('486'), findsOneWidget);
    expect(find.text('143'), findsOneWidget);

    // Test Satellite Chip 2 (Firewall -> Settings)
    await tester.tap(find.byKey(const Key('chip_firewall')));
    await tester.pump();
    expect(find.text('Settings'), findsOneWidget);

    // Return home via bottom pill and test Satellite Chip 3 (Sync -> Config Sync)
    await tester.tap(find.byKey(const Key('nav_mob_home')));
    await tester.pump();
    await tester.tap(find.byKey(const Key('chip_sync')));
    await tester.pump();
    expect(find.text('Config Sync'), findsOneWidget);

    // Return home and test Satellite Chip 4 (Lists -> Filter Setup)
    await tester.tap(find.byKey(const Key('nav_mob_home')));
    await tester.pump();
    await tester.tap(find.byKey(const Key('chip_lists')));
    await tester.pump();
    expect(find.text('Filter Setup'), findsOneWidget);

    // Test remaining TopBar buttons 1-by-1
    await tester.tap(find.byKey(const Key('mob_top_sync_btn')));
    await tester.pump();
    expect(find.text('Config Sync'), findsOneWidget);

    await tester.tap(find.byKey(const Key('mob_top_logs_btn')));
    await tester.pump();
    expect(find.text('DNS Query Logs'), findsOneWidget);

    await tester.tap(find.byKey(const Key('mob_top_filters_btn')));
    await tester.pump();
    expect(find.text('Filter Setup'), findsOneWidget);
  });

  testWidgets(
      '2. Query Logs filter pills (All, Blocked, Allowed) and Filter Lists toggles work 1-by-1',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(390, 844);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);

    await tester.pumpWidget(const AdSinkDnsApp());
    await tester.pump(const Duration(milliseconds: 200));

    // Navigate to Query Logs
    await tester.tap(find.byKey(const Key('nav_mob_logs')));
    await tester.pump();

    // All mode shows both blocked (googleads.g.doubleclick.net) and allowed (github.com)
    expect(find.text('googleads.g.doubleclick.net'), findsOneWidget);
    expect(find.text('github.com'), findsOneWidget);

    // Filter by Blocked only -> github.com disappears
    await tester.tap(find.byKey(const Key('log_filter_blocked')));
    await tester.pump();
    expect(find.text('googleads.g.doubleclick.net'), findsOneWidget);
    expect(find.text('github.com'), findsNothing);

    // Filter by Allowed only -> googleads disappears, github.com is visible
    await tester.tap(find.byKey(const Key('log_filter_allowed')));
    await tester.pump();
    expect(find.text('googleads.g.doubleclick.net'), findsNothing);
    expect(find.text('github.com'), findsOneWidget);

    // Navigate to Filter Setup (Filter Lists)
    await tester.tap(find.byKey(const Key('nav_mob_filters')));
    await tester.pump();

    // Reject insecure http:// filter URL via Anti-Quishing guard
    await tester.enterText(
      find.byKey(const Key('custom_filter_input')),
      'http://insecure.example.org/hosts.txt',
    );
    await tester.tap(find.byKey(const Key('add_custom_filter_btn')));
    await tester.pump();
    expect(
      find.textContaining('Custom filter list URLs must use https://'),
      findsOneWidget,
    );

    // Add valid https:// filter list URL
    await tester.enterText(
      find.byKey(const Key('custom_filter_input')),
      'https://oisd.nl/domainswild.txt',
    );
    await tester.tap(find.byKey(const Key('add_custom_filter_btn')));
    await tester.pump();
    expect(find.text('https://oisd.nl/domainswild.txt'), findsOneWidget);

    // Add valid custom domain rule
    await tester.enterText(
      find.byKey(const Key('custom_filter_input')),
      'ads.custom-tracker.example',
    );
    await tester.tap(find.byKey(const Key('add_custom_filter_btn')));
    await tester.pump();
    expect(find.text('ads.custom-tracker.example'), findsOneWidget);

    // Toggle REF #2 off and REF #5 on
    await tester.ensureVisible(find.byKey(const Key('toggle_ref_2')));
    await tester.tap(find.byKey(const Key('toggle_ref_2')));
    await tester.pump();
    await tester.ensureVisible(find.byKey(const Key('toggle_ref_5')));
    await tester.tap(find.byKey(const Key('toggle_ref_5')));
    await tester.pump();
  });

  testWidgets(
      '3. Config Sync & QR gating (only works when valid) and Settings toggles mutate state 1-by-1 on Desktop & Mobile',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(1280, 860);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);

    await tester.pumpWidget(const AdSinkDnsApp());
    await tester.pump(const Duration(milliseconds: 200));

    // Desktop Server Stop / Start button & mini-hex toggle
    expect(find.text('Local DNS Server is running'), findsOneWidget);
    await tester.tap(find.byKey(const Key('pc_toggle_server_btn')));
    await tester.pump();
    expect(find.text('Local DNS Server is stopped'), findsOneWidget);
    await tester.tap(find.byKey(const Key('pc_mini_hex_toggle')));
    await tester.pump();
    expect(find.text('Local DNS Server is running'), findsOneWidget);

    // Desktop Sidebar Collapse & Expand
    await tester.tap(find.byKey(const Key('sidebar_collapse_btn')));
    await tester.pump();
    expect(find.text('DNS Console'), findsNothing);
    await tester.tap(find.byKey(const Key('sidebar_collapse_btn')));
    await tester.pump();
    expect(find.text('DNS Console'), findsOneWidget);

    // Navigate to Settings and toggle each setting 1-by-1
    await tester.tap(find.byKey(const Key('nav_pc_settings')));
    await tester.pump();

    expect(find.text('Dark'), findsOneWidget);
    expect(find.text('Disabled (Zero network noise)'), findsOneWidget);

    // Toggle Theme Dark -> Light
    await tester.tap(find.byKey(const Key('setting_theme_card')));
    await tester.pump();
    expect(find.text('Light'), findsOneWidget);

    // Toggle Kill-Switch, Screen-Off Cutoff, SafeSearch off 1-by-1
    await tester.tap(find.byKey(const Key('setting_kill_switch_toggle')));
    await tester.pump();
    await tester.tap(find.byKey(const Key('setting_screen_off_toggle')));
    await tester.pump();
    await tester.tap(find.byKey(const Key('setting_safesearch_toggle')));
    await tester.pump();

    // Navigate to Config Sync and verify exported PS1 code reflects KS=0;SS=0;SC=0;TH=LIGHT
    await tester.tap(find.byKey(const Key('nav_pc_sync')));
    await tester.pump();

    await tester.tap(find.byKey(const Key('manual_offline_sync_tile')));
    await tester.pump();

    final syncField = tester.widget<TextField>(
      find.byKey(const Key('offline_sync_code_input')),
    );
    final exportedCode = syncField.controller?.text ?? '';
    expect(exportedCode.contains('KS=0'), isTrue);
    expect(exportedCode.contains('SS=0'), isTrue);
    expect(exportedCode.contains('SC=0'), isTrue);
    expect(exportedCode.contains('TH=LIGHT'), isTrue);

    // Verify Local Wi-Fi Sync is OFF by default (LAN peer card greyed out) and activates when toggled ON
    expect(find.byKey(const Key('lan_nearby_panel')), findsOneWidget);
    expect(
      find.text('Enable Wi-Fi Sync above to discover devices on your network.'),
      findsOneWidget,
    );
    await tester.tap(find.byKey(const Key('lan_sync_toggle')));
    await tester.pump();
    expect(find.byKey(const Key('lan_nearby_panel')), findsOneWidget);
    expect(
      find.text('Enable Wi-Fi Sync above to discover devices on your network.'),
      findsNothing,
    );

    // Switch to User role to test pasting Admin sync codes (Admin export is read-only)
    await tester.tap(find.byKey(const Key('nav_pc_settings')));
    await tester.pump();
    await tester.drag(find.byType(ListView).first, const Offset(0, -400));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('role_user_btn')));
    await tester.pump();
    await tester.tap(find.byKey(const Key('nav_pc_sync')));
    await tester.pump();

    // Verify every invalid/quishing payload is rejected without mutating settings
    for (final badPayload in <String>[
      'http://phish.example/qr',
      'https://phish.example/qr',
      'javascript:alert(1)',
      'intent://scan/#Intent',
      'file:///etc/passwd',
      'data:text/html,evil',
      'INVALID_GARBAGE_PAYLOAD',
    ]) {
      await tester.ensureVisible(
        find.byKey(const Key('offline_sync_code_input')),
      );
      await tester.enterText(
        find.byKey(const Key('offline_sync_code_input')),
        badPayload,
      );
      await tester.tap(find.byKey(const Key('paste_sync_code_btn')));
      await tester.pump();
      expect(find.byKey(const Key('accept_admin_sync_btn')), findsNothing);
    }

    // Valid PS1 payload passes inspection, shows Accept Admin Sync popup, and applies Replace mode
    await tester.ensureVisible(
      find.byKey(const Key('offline_sync_code_input')),
    );
    await tester.enterText(
      find.byKey(const Key('offline_sync_code_input')),
      'PS1:F=1,4;U=https://adaway.org/hosts.txt;D=synced.example.org;KS=1;SS=1;SC=1;TH=DARK;SIG=9f8a',
    );
    await tester.tap(find.byKey(const Key('paste_sync_code_btn')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('accept_admin_sync_btn')), findsOneWidget);

    await tester.tap(find.byKey(const Key('accept_admin_sync_btn')));
    await tester.pumpAndSettle();
    expect(
      find.textContaining('Applied Config Sync in Replace mode'),
      findsOneWidget,
    );

    // Verify theme returned to Dark after Replace sync
    await tester.tap(find.byKey(const Key('nav_pc_settings')));
    await tester.pump();
    expect(find.text('Dark'), findsOneWidget);
  });

  test('4. UI source code and pubspec enforce Material Icons font, zero emojis, and 100% English', () {
    final pubspec = File('pubspec.yaml').readAsStringSync();
    expect(
      pubspec.contains('uses-material-design: true'),
      isTrue,
      reason: 'pubspec.yaml must include uses-material-design: true so icons render on PC & Android',
    );

    final mainDartFile = File('lib/main.dart');
    expect(mainDartFile.existsSync(), isTrue);
    final source = mainDartFile.readAsStringSync();

    for (final forbiddenFrench in <String>[
      '[P2P]',
      'INACTIF',
      'TRAFIC DIRECT',
      'Navigateur Web',
      'Notes Locales',
      'Flux Vidéo',
      'Bloqué :',
      'Autorisé',
    ]) {
      expect(
        source.contains(forbiddenFrench),
        isFalse,
        reason: 'Found leftover French string: $forbiddenFrench',
      );
    }

    final emojiRegex = RegExp(
      r'[\u{1F300}-\u{1F9FF}\u{2600}-\u{26FF}\u{2700}-\u{27BF}]',
      unicode: true,
    );
    expect(
      emojiRegex.hasMatch(source),
      isFalse,
      reason: 'Found forbidden emoji character in lib/main.dart',
    );
  });
}
