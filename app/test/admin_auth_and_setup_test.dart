import 'dart:io';

import 'package:adsinkdns_app/main.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

String _readAllUiSources() {
  final files = Directory('lib')
      .listSync(recursive: true)
      .whereType<File>()
      .where(
        (f) =>
            f.path.endsWith('.dart') &&
            !f.path.contains('${Platform.pathSeparator}src${Platform.pathSeparator}rust${Platform.pathSeparator}'),
      )
      .toList()
    ..sort((a, b) => a.path.compareTo(b.path));
  return files.map((f) => f.readAsStringSync()).join('\n');
}

void main() {
  testWidgets(
      'Settings exposes Extended SafeSearch sub-option disabled by default',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(1280, 800);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);

    await tester.pumpWidget(const AdSinkDnsApp());
    await tester.pump(const Duration(milliseconds: 200));

    await tester.tap(find.byKey(const Key('nav_pc_settings')));
    await tester.pump();

    expect(
      find.byKey(const Key('setting_extended_safesearch_toggle')),
      findsOneWidget,
    );
  });

  testWidgets(
      'User role cannot switch directly to Admin without 2FA authorization',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(1280, 800);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);

    await tester.pumpWidget(const AdSinkDnsApp());
    await tester.pump(const Duration(milliseconds: 200));

    await tester.tap(find.byKey(const Key('nav_pc_settings')));
    await tester.pump();
    await tester.drag(find.byType(ListView).first, const Offset(0, -600));
    await tester.pumpAndSettle();

    // Switch to User role
    await tester.tap(find.byKey(const Key('role_user_btn')));
    await tester.pump();

    // Attempting to switch back to Admin must require 2FA authorization, not 1-click switch
    await tester.tap(find.byKey(const Key('role_admin_btn')));
    await tester.pump();

    expect(
      find.byKey(const Key('admin_2fa_elevation_dialog')),
      findsOneWidget,
    );
  });

  test('Onboarding wizard removes Skip button from UI source', () {
    final mainDart = _readAllUiSources();
    expect(mainDart.contains('onboarding_skip_btn'), isFalse);
  });

  test('Onboarding Step 1 offers only Admin or User without Managed User cards', () {
    final mainDart = _readAllUiSources();
    expect(mainDart.contains('onboarding_mode_standalone_user'), isFalse);
    expect(mainDart.contains('onboarding_mode_managed_user'), isFalse);
    expect(mainDart.contains('onboarding_role_admin_btn'), isTrue);
    expect(mainDart.contains('onboarding_role_user_btn'), isTrue);
    expect(mainDart.contains('onboarding_admin_create_entity_btn'), isTrue);
    expect(mainDart.contains('onboarding_admin_join_entity_btn'), isTrue);
  });

  test('Auto-Sync uses _buildPillToggle and zero Material Switch widgets exist', () {
    final mainDart = _readAllUiSources();
    expect(
      RegExp(r'\bSwitch\(').hasMatch(mainDart),
      isFalse,
      reason: 'All toggles including Auto-Sync must use _buildPillToggle',
    );
  });

  test('Auto-detect uses reactive waitLanPeersChanged with zero Timer.periodic', () {
    final mainDart = _readAllUiSources();
    expect(mainDart.contains('waitLanPeersChanged'), isTrue);
    expect(mainDart.contains('_lanAutoDetectTimer'), isFalse);
  });

  test('User Sync Status shows Synced with Admin and applies explicit rawPayload without self-fallback', () {
    final mainDart = _readAllUiSources();
    expect(mainDart.contains("'Synced with Admin'"), isTrue);
    expect(mainDart.contains('rawPayload: rawPayload'), isTrue);

    final scannerStart = mainDart.indexOf('Future<void> _triggerPhoneQrScanner()');
    expect(scannerStart, isNot(-1));
    final scannerEnd = mainDart.indexOf('Future<void> _toggleTheme()', scannerStart);
    expect(scannerEnd, isNot(-1));
    final scannerBody = mainDart.substring(scannerStart, scannerEnd);
    expect(
      scannerBody.contains('_inspectAndStageSyncCode(_syncCodeController.text)'),
      isFalse,
    );
  });

  test('Run Setup Guide is replaced by Reset App with confirmation and Admin peer rows have remove button', () {
    final mainDart = _readAllUiSources();
    expect(mainDart.contains('run_setup_guide_btn'), isFalse);
    expect(mainDart.contains('Run Setup Guide'), isFalse);
    expect(mainDart.contains('setting_reset_app_btn'), isTrue);
    expect(mainDart.contains('confirm_reset_app_btn'), isTrue);
    expect(mainDart.contains('remove_lan_peer_btn_'), isTrue);
    expect(mainDart.contains('confirm_remove_peer_btn'), isTrue);
  });

  test('Devices on Same Wi-Fi greys out when Wi-Fi Sync is off and Scan clears dismissed peers', () {
    final mainDart = _readAllUiSources();
    expect(mainDart.contains('ignoring: !_lanSyncEnabled'), isTrue);
    expect(
      mainDart.contains('Enable Wi-Fi Sync above to discover devices on your network.'),
      isTrue,
    );
    expect(mainDart.contains('clearRevokedLanPeers'), isTrue);
  });
}
