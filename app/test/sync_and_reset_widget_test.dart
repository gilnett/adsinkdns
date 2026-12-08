import 'package:adsinkdns_app/main.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  testWidgets(
      'Wi-Fi Sync OFF visually greys out and disables Auto-detect and Scan controls',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(1280, 900);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);

    await tester.pumpWidget(const AdSinkDnsApp());
    await tester.pump(const Duration(milliseconds: 200));

    await tester.tap(find.byKey(const Key('nav_pc_sync')));
    await tester.pumpAndSettle();

    final lanToggle = find.byKey(const Key('lan_sync_toggle'));
    await tester.scrollUntilVisible(
      lanToggle,
      250,
      scrollable: find.byType(Scrollable).first,
    );
    await tester.pumpAndSettle();
    expect(lanToggle, findsOneWidget);

    await tester.scrollUntilVisible(
      find.text('Devices on Same Wi-Fi'),
      250,
      scrollable: find.byType(Scrollable).first,
    );
    await tester.pumpAndSettle();
    expect(find.text('Devices on Same Wi-Fi'), findsOneWidget);

    // Ensure Wi-Fi Sync starts OFF or toggle it OFF and verify greyed-out state
    final helperText = find.text(
      'Enable Wi-Fi Sync above to discover devices on your network.',
    );
    if (helperText.evaluate().isEmpty) {
      await tester.ensureVisible(lanToggle);
      await tester.pumpAndSettle();
      await tester.tap(lanToggle);
      await tester.pumpAndSettle();
    }

    await tester.scrollUntilVisible(
      helperText,
      250,
      scrollable: find.byType(Scrollable).first,
    );
    await tester.pumpAndSettle();
    expect(helperText, findsOneWidget);
    final scanFinder = find.text('Scan');
    expect(scanFinder, findsOneWidget);

    final opacityOff = tester.widget<Opacity>(
      find.ancestor(of: scanFinder, matching: find.byType(Opacity)).first,
    );
    final ignoreOff = tester.widget<IgnorePointer>(
      find.ancestor(of: scanFinder, matching: find.byType(IgnorePointer)).first,
    );
    expect(opacityOff.opacity, closeTo(0.45, 0.01));
    expect(ignoreOff.ignoring, isTrue);

    // Toggle Wi-Fi Sync ON and verify controls become interactive at full opacity
    await tester.scrollUntilVisible(
      lanToggle,
      -250,
      scrollable: find.byType(Scrollable).first,
    );
    await tester.ensureVisible(lanToggle);
    await tester.pumpAndSettle();
    await tester.tap(lanToggle);
    await tester.pumpAndSettle();

    await tester.scrollUntilVisible(
      scanFinder,
      250,
      scrollable: find.byType(Scrollable).first,
    );
    await tester.pumpAndSettle();
    expect(helperText, findsNothing);
    final opacityOn = tester.widget<Opacity>(
      find.ancestor(of: scanFinder, matching: find.byType(Opacity)).first,
    );
    final ignoreOn = tester.widget<IgnorePointer>(
      find.ancestor(of: scanFinder, matching: find.byType(IgnorePointer)).first,
    );
    expect(opacityOn.opacity, closeTo(1.0, 0.01));
    expect(ignoreOn.ignoring, isFalse);
  });

  testWidgets(
      'Settings replaces Run Setup Guide with Reset App and shows confirmation dialog',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(1280, 900);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);

    await tester.pumpWidget(const AdSinkDnsApp());
    await tester.pump(const Duration(milliseconds: 200));

    await tester.tap(find.byKey(const Key('nav_pc_settings')));
    await tester.pumpAndSettle();

    expect(find.text('Run Setup Guide'), findsNothing);

    final resetBtn = find.byKey(const Key('setting_reset_app_btn'));
    await tester.scrollUntilVisible(
      resetBtn,
      250,
      scrollable: find.byType(Scrollable).first,
    );
    await tester.pumpAndSettle();
    expect(resetBtn, findsOneWidget);

    await tester.tap(resetBtn);
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('confirm_reset_app_btn')), findsOneWidget);
    expect(find.text('Cancel'), findsOneWidget);

    await tester.tap(find.text('Cancel'));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('confirm_reset_app_btn')), findsNothing);
  });

  testWidgets(
      'Sync and Settings tabs contain zero Material Switch widgets in live widget tree',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(1280, 900);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);

    await tester.pumpWidget(const AdSinkDnsApp());
    await tester.pump(const Duration(milliseconds: 200));

    await tester.tap(find.byKey(const Key('nav_pc_sync')));
    await tester.pumpAndSettle();
    expect(find.byType(Switch), findsNothing);

    await tester.tap(find.byKey(const Key('nav_pc_settings')));
    await tester.pumpAndSettle();
    expect(find.byType(Switch), findsNothing);
  });

  testWidgets(
      'Phone viewport (390x844) in Admin role renders Sync tab with zero RenderFlex overflow',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(390, 844);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);

    await tester.pumpWidget(const AdSinkDnsApp());
    await tester.pump(const Duration(milliseconds: 200));

    await tester.tap(find.byKey(const Key('nav_mob_sync')));
    await tester.pumpAndSettle();

    await tester.scrollUntilVisible(
      find.text('Devices on Same Wi-Fi'),
      250,
      scrollable: find.byType(Scrollable).first,
    );
    await tester.pumpAndSettle();
    expect(find.text('Devices on Same Wi-Fi'), findsOneWidget);
    expect(find.text('Auto-detect'), findsOneWidget);
    expect(find.text('Scan'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets(
      'User role Sync tab hides Admin-only peer discovery card and shows clean status',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(1280, 900);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);

    await tester.pumpWidget(const AdSinkDnsApp());
    await tester.pump(const Duration(milliseconds: 200));

    await tester.tap(find.byKey(const Key('nav_pc_settings')));
    await tester.pumpAndSettle();
    final userRoleBtn = find.byKey(const Key('role_user_btn'));
    await tester.scrollUntilVisible(
      userRoleBtn,
      250,
      scrollable: find.byType(Scrollable).first,
    );
    await tester.ensureVisible(userRoleBtn);
    await tester.pumpAndSettle();
    await tester.tap(userRoleBtn);
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const Key('nav_pc_sync')));
    await tester.pumpAndSettle();

    expect(find.text('Devices on Same Wi-Fi'), findsNothing);
    expect(find.text('Waiting for Admin'), findsOneWidget);
  });

  testWidgets(
      'Android QR scanner error or cancel does not silently apply local exported sync code',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(390, 844);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);

    debugDefaultTargetPlatformOverride = TargetPlatform.android;
    addTearDown(() {
      debugDefaultTargetPlatformOverride = null;
    });

    const qrChannel = MethodChannel('com.adsinkdns.app/qr_camera');
    var throwCameraError = false;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(qrChannel, (MethodCall call) async {
      switch (call.method) {
        case 'isCameraAvailable':
        case 'hasCameraPermission':
        case 'requestCameraPermission':
          return true;
        case 'scanQrCode':
        case 'captureQrFrame':
          if (throwCameraError) {
            throw PlatformException(
              code: 'CAMERA_FAILED',
              message: 'Simulated camera failure',
            );
          }
          return null; // User cancelled camera capture
        default:
          return null;
      }
    });
    addTearDown(() {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(qrChannel, null);
    });

    await tester.pumpWidget(const AdSinkDnsApp());
    await tester.pump(const Duration(milliseconds: 200));

    await tester.tap(find.byKey(const Key('nav_mob_sync')));
    await tester.pumpAndSettle();

    final scanQrBtn = find.byKey(const Key('mob_qr_scanner_box'));
    await tester.scrollUntilVisible(
      scanQrBtn,
      250,
      scrollable: find.byType(Scrollable).first,
    );
    await tester.pumpAndSettle();

    // 1) Camera cancelled -> must NOT silently open import modal or apply local code
    await tester.tap(scanQrBtn);
    await tester.pumpAndSettle();
    expect(find.text('Synced with Admin'), findsNothing);
    expect(find.text('Apply Sync'), findsNothing);

    // 2) Camera throws PlatformException -> must NOT silently apply local code
    throwCameraError = true;
    await tester.tap(scanQrBtn);
    await tester.pumpAndSettle();
    expect(find.text('Synced with Admin'), findsNothing);
    expect(find.text('Apply Sync'), findsNothing);
  });

  testWidgets(
      'Android scanQrCode rejects quishing URI and opens sync modal on valid PS1 payload',
      (WidgetTester tester) async {
    debugDefaultTargetPlatformOverride = TargetPlatform.android;
    tester.view.physicalSize = const Size(412, 915);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(() {
      debugDefaultTargetPlatformOverride = null;
      tester.view.reset();
    });

    const qrChannel = MethodChannel('com.adsinkdns.app/qr_camera');
    String? mockScannedPayload = 'https://evil.example/quishing';
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(qrChannel, (MethodCall call) async {
      if (call.method == 'scanQrCode') {
        return mockScannedPayload;
      }
      return null;
    });
    addTearDown(() {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(qrChannel, null);
    });

    await tester.pumpWidget(const AdSinkDnsApp());
    await tester.pump(const Duration(milliseconds: 200));

    await tester.tap(find.byKey(const Key('nav_mob_sync')));
    await tester.pumpAndSettle();

    final scanQrBtn = find.byKey(const Key('mob_qr_scanner_box'));
    await tester.scrollUntilVisible(
      scanQrBtn,
      250,
      scrollable: find.byType(Scrollable).first,
    );
    await tester.pumpAndSettle();

    // 1) Disallowed web URI -> rejected by OWASP Anti-Quishing Guard
    await tester.tap(scanQrBtn);
    await tester.pumpAndSettle();
    expect(find.textContaining('Anti-Quishing'), findsOneWidget);
    expect(find.text('Accept & Sync'), findsNothing);

    // 2) Valid PS1 payload -> opens Accept & Sync confirmation dialog
    mockScannedPayload =
        'PS1:F=1,2,3;U=https://adaway.org/hosts.txt;INC=1;KS=0;SS=1;SC=0;TH=DARK';
    await tester.tap(scanQrBtn);
    await tester.pumpAndSettle();
    expect(find.text('Accept & Sync'), findsOneWidget);
  });

  testWidgets(
      'PC QR reveal renders 224x224 box with Refresh button and QrMatrixPainter repaints on new modules',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(1280, 900);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);

    await tester.pumpWidget(const AdSinkDnsApp());
    await tester.pump(const Duration(milliseconds: 200));

    await tester.tap(find.byKey(const Key('nav_pc_sync')));
    await tester.pumpAndSettle();

    final revealBtn = find.byKey(const Key('show_pc_qr_btn'));
    await tester.scrollUntilVisible(
      revealBtn,
      250,
      scrollable: find.byType(Scrollable).first,
    );
    await tester.pumpAndSettle();
    await tester.tap(revealBtn);
    await tester.pumpAndSettle();

    final qrBoxFinder = find.byKey(const Key('pc_qr_display_box'));
    expect(qrBoxFinder, findsOneWidget);
    final boxSize = tester.getSize(qrBoxFinder);
    expect(boxSize.width, 224.0);
    expect(boxSize.height, 224.0);
    expect(find.byKey(const Key('refresh_pc_qr_btn')), findsOneWidget);

    // Verify QrMatrixPainter.shouldRepaint catches refreshed module lists of equal length
    final modulesA = List<bool>.filled(25, true);
    final modulesB = List<bool>.filled(25, false);
    final painterA = QrMatrixPainter(matrixWidth: 5, modules: modulesA);
    final painterASame = QrMatrixPainter(matrixWidth: 5, modules: modulesA);
    final painterB = QrMatrixPainter(matrixWidth: 5, modules: modulesB);
    expect(painterASame.shouldRepaint(painterA), isFalse);
    expect(painterB.shouldRepaint(painterA), isTrue);
  });

  testWidgets(
      'Sync tab uses Manual label and exposes Include Security & Theme Settings outside Manual tile',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(1280, 900);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);

    await tester.pumpWidget(const AdSinkDnsApp());
    await tester.pump(const Duration(milliseconds: 200));

    await tester.tap(find.byKey(const Key('nav_pc_sync')));
    await tester.pumpAndSettle();

    expect(find.text('Manual / Offline Code'), findsNothing);
    expect(find.text('Manual'), findsOneWidget);
    expect(
      find.byKey(const Key('sync_include_settings_toggle')),
      findsOneWidget,
      reason: 'Include Security & Theme Settings must be visible without expanding Manual',
    );
  });

  testWidgets(
      'Paired User locks Wi-Fi Sync ON, hides toggle, and logs Synced from Admin in Live Activity',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(390, 844);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);

    await tester.pumpWidget(const AdSinkDnsApp());
    await tester.pump(const Duration(milliseconds: 200));

    // Switch to User role in Settings
    await tester.tap(find.byKey(const Key('nav_mob_settings')));
    await tester.pumpAndSettle();
    final userRoleBtn = find.byKey(const Key('role_user_btn'));
    await tester.scrollUntilVisible(
      userRoleBtn,
      250,
      scrollable: find.byType(Scrollable).first,
    );
    await tester.pumpAndSettle();
    await tester.tap(userRoleBtn);
    await tester.pumpAndSettle();

    // Go to Sync tab -> expand Manual -> paste & accept Admin PS1 code
    await tester.tap(find.byKey(const Key('nav_mob_sync')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('lan_sync_toggle')), findsOneWidget);

    await tester.tap(find.byKey(const Key('manual_offline_sync_tile')));
    await tester.pumpAndSettle();
    await tester.enterText(
      find.byKey(const Key('offline_sync_code_input')),
      'PS1:F=1,2,3;U=https://adaway.org/hosts.txt;INC=1;KS=0;SS=1;SC=0;TH=DARK',
    );
    await tester.tap(find.byKey(const Key('paste_sync_code_btn')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('accept_admin_sync_btn')));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('lan_sync_locked_badge')), findsOneWidget);
    expect(find.text('Locked ON'), findsOneWidget);
    expect(find.byKey(const Key('lan_sync_toggle')), findsNothing);
    expect(find.text('Live Activity'), findsOneWidget);
    expect(find.textContaining('Synced from Desktop-Windows-PC'), findsOneWidget);
  });
}
