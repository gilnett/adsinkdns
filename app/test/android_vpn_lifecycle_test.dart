import 'package:adsinkdns_app/main.dart';
import 'package:adsinkdns_app/src/rust/api/dto.dart';
import 'package:adsinkdns_app/src/rust/api/engine.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

class FakeAdSinkDnsEngine implements AdSinkDnsEngine {
  FakeAdSinkDnsEngine({
    required bool desiredShieldActive,
    required bool shieldActive,
    bool androidNotificationsEnabled = true,
    bool launchAtStartup = true,
  })  : _desiredShieldActive = desiredShieldActive,
        _shieldActive = shieldActive,
        _androidNotificationsEnabled = androidNotificationsEnabled,
        _launchAtStartup = launchAtStartup;

  bool _desiredShieldActive;
  bool _shieldActive;
  bool _androidNotificationsEnabled;
  bool _launchAtStartup;

  int startProtectionCalls = 0;
  int stopProtectionCalls = 0;
  final List<bool> setNotificationsCalls = <bool>[];

  DashboardStateDto _buildDashboard() {
    return DashboardStateDto(
      shieldActive: _shieldActive,
      status: _shieldActive
          ? ProtectionStatus.active
          : ProtectionStatus.paused,
      dnsListenAddr: '127.0.0.1:15353',
      totalQueries: 0,
      blockedQueries: 0,
      blockRatePct: 0.0,
      activeRulesCount: 420,
      activeListsCount: 4,
      uptimeSecs: 10,
      avgLatencyMs: 1.0,
      lanSyncEnabled: false,
      launchAtStartup: _launchAtStartup,
      desiredShieldActive: _desiredShieldActive,
      androidNotificationsEnabled: _androidNotificationsEnabled,
      onboardingCompleted: true,
      safesearchEnabled: true,
      killSwitchArmed: true,
      screenOffCutoff: true,
      theme: ThemeModePreference.dark,
      filterCatalog: const <FilterCatalogEntryDto>[],
      customFilterUrls: const <CustomFilterUrlDto>[],
      customDomains: const <CustomDomainRuleDto>[],
      recentLogs: const <RecentDnsQueryDto>[],
    );
  }

  @override
  Future<DashboardStateDto> getDashboardState() async => _buildDashboard();

  @override
  Future<void> startProtection() async {
    startProtectionCalls++;
    _shieldActive = true;
    _desiredShieldActive = true;
  }

  @override
  Future<void> stopProtection() async {
    stopProtectionCalls++;
    _shieldActive = false;
    _desiredShieldActive = false;
  }

  @override
  Future<DashboardStateDto> setAndroidNotificationsEnabled({
    required bool enabled,
  }) async {
    _androidNotificationsEnabled = enabled;
    setNotificationsCalls.add(enabled);
    return _buildDashboard();
  }

  @override
  Future<DashboardStateDto> setLaunchAtStartup({required bool enabled}) async {
    _launchAtStartup = enabled;
    return _buildDashboard();
  }

  @override
  Future<ConfigSyncExportDto> configSyncExport({
    bool includeSettings = true,
  }) async {
    return ConfigSyncExportDto(
      qrJson: '{}',
      syncCode: 'PS1:F=1;KS=1;SS=1;TH=DARK;SIG=0000',
      devName: 'AdSinkDNS',
      ts: 1700000000,
      flags: 1,
      filterIds: const <int>[1],
      customFilterUrls: const <String>[],
      customDomains: const <String>[],
      lanIp: null,
      lanPort: null,
      qrMatrixWidth: 21,
      qrMatrixModules: List<bool>.filled(21 * 21, false),
    );
  }

  @override
  Future<List<LanPeerDto>> listLanPeers() async => const <LanPeerDto>[];

  @override
  Stream<EngineStateDto> get stateStream =>
      const Stream<EngineStateDto>.empty();

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

void main() {
  const MethodChannel vpnChannel = MethodChannel('com.adsinkdns.app/vpn');

  tearDown(() {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(vpnChannel, null);
  });

  Future<void> configureMobileSurface(WidgetTester tester) async {
    tester.view.physicalSize = const Size(390, 844);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(() {
      tester.view.resetPhysicalSize();
      tester.view.resetDevicePixelRatio();
    });
  }

  testWidgets(
    'Scenario 2: Android Notifications toggle OFF/ON and permission denial',
    variant: TargetPlatformVariant.only(TargetPlatform.android),
    (WidgetTester tester) async {
      await configureMobileSurface(tester);

      final fakeEngine = FakeAdSinkDnsEngine(
        desiredShieldActive: true,
        shieldActive: true,
        androidNotificationsEnabled: true,
      );
      final calls = <MethodCall>[];
      bool permissionGrantResult = true;

      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(vpnChannel, (MethodCall call) async {
        calls.add(call);
        switch (call.method) {
          case 'isVpnActive':
            return true;
          case 'getNativeDesiredShieldState':
            return true;
          case 'getKeepAliveStatus':
            return <String, Object>{
              'alwaysOnVpn': true,
              'batteryUnrestricted': true,
            };
          case 'requestNotificationPermission':
            return permissionGrantResult;
          case 'setNotificationsEnabled':
          case 'setLaunchAtStartup':
            return true;
          case 'getPendingInterruptionCause':
            return null;
          default:
            return true;
        }
      });

      await tester.pumpWidget(AdSinkDnsApp(engine: fakeEngine));
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('nav_mob_settings')));
      await tester.pumpAndSettle();

      final toggleFinder =
          find.byKey(const Key('setting_android_notifications_toggle'));
      await tester.ensureVisible(toggleFinder);
      await tester.pumpAndSettle();

      calls.clear();
      // Toggle OFF -> no permission request, no stopVpn, sends enabled=false
      await tester.tap(toggleFinder);
      await tester.pumpAndSettle();

      expect(
        calls.any((c) => c.method == 'requestNotificationPermission'),
        isFalse,
      );
      expect(calls.any((c) => c.method == 'stopVpn'), isFalse);
      expect(
        calls.any(
          (c) =>
              c.method == 'setNotificationsEnabled' &&
              (c.arguments as Map)['enabled'] == false,
        ),
        isTrue,
      );
      expect(fakeEngine.setNotificationsCalls.last, isFalse);

      // Toggle ON with permission denied -> stays OFF and shows ASCII banner
      calls.clear();
      permissionGrantResult = false;
      await tester.tap(toggleFinder);
      await tester.pumpAndSettle();

      expect(
        calls.any((c) => c.method == 'requestNotificationPermission'),
        isTrue,
      );
      expect(
        calls.any((c) => c.method == 'setNotificationsEnabled'),
        isFalse,
      );
      expect(
        find.text('Notification permission denied by Android.'),
        findsOneWidget,
      );

      // Toggle ON with permission granted -> sends enabled=true
      calls.clear();
      permissionGrantResult = true;
      await tester.tap(toggleFinder);
      await tester.pumpAndSettle();

      expect(
        calls.any(
          (c) =>
              c.method == 'setNotificationsEnabled' &&
              (c.arguments as Map)['enabled'] == true,
        ),
        isTrue,
      );
      expect(fakeEngine.setNotificationsCalls.last, isTrue);
    },
  );

  testWidgets(
    'Scenario 6: Explicit Stop via Hex Shield button pauses protection without banner',
    variant: TargetPlatformVariant.only(TargetPlatform.android),
    (WidgetTester tester) async {
      await configureMobileSurface(tester);

      final fakeEngine = FakeAdSinkDnsEngine(
        desiredShieldActive: true,
        shieldActive: true,
      );
      final calls = <MethodCall>[];

      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(vpnChannel, (MethodCall call) async {
        calls.add(call);
        switch (call.method) {
          case 'isVpnActive':
            return true;
          case 'getNativeDesiredShieldState':
            return true;
          case 'getPendingInterruptionCause':
            return null;
          default:
            return true;
        }
      });

      await tester.pumpWidget(AdSinkDnsApp(engine: fakeEngine));
      await tester.pumpAndSettle();
      expect(find.text('Protected'), findsOneWidget);

      await tester.tap(find.byKey(const Key('hex_shield_button')));
      await tester.pumpAndSettle();

      expect(calls.any((c) => c.method == 'stopVpn'), isTrue);
      expect(fakeEngine.stopProtectionCalls, greaterThanOrEqualTo(1));
      expect(find.text('Unprotected'), findsOneWidget);
      expect(find.byKey(const Key('status_notification_banner')), findsNothing);
    },
  );

  testWidgets(
    'Scenario 7 Case A: Clear All + reopen auto-restarts VPN with zero misleading top pop-up',
    variant: TargetPlatformVariant.only(TargetPlatform.android),
    (WidgetTester tester) async {
      await configureMobileSurface(tester);

      final fakeEngine = FakeAdSinkDnsEngine(
        desiredShieldActive: true,
        shieldActive: false,
      );
      final calls = <MethodCall>[];

      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(vpnChannel, (MethodCall call) async {
        calls.add(call);
        switch (call.method) {
          case 'isVpnActive':
            return false;
          case 'getNativeDesiredShieldState':
            return true;
          case 'getPendingInterruptionCause':
            return 'DNS shield was stopped by the system cleaner (Clear All / OneKeyClean). Tap Restart Shield to resume.';
          case 'startVpn':
            return true;
          default:
            return true;
        }
      });

      await tester.pumpWidget(AdSinkDnsApp(engine: fakeEngine));
      await tester.pumpAndSettle();

      expect(calls.any((c) => c.method == 'startVpn'), isTrue);
      expect(fakeEngine.startProtectionCalls, greaterThanOrEqualTo(1));
      expect(find.text('Protected'), findsOneWidget);
      expect(find.byKey(const Key('status_notification_banner')), findsNothing);
      expect(
        find.textContaining('Tap Restart Shield to resume'),
        findsNothing,
      );
      expect(
        find.textContaining('was stopped by the system'),
        findsNothing,
      );
    },
  );

  testWidgets(
    'Scenario 7 Case B: Clear All + reopen shows error banner only when auto-restart fails',
    variant: TargetPlatformVariant.only(TargetPlatform.android),
    (WidgetTester tester) async {
      await configureMobileSurface(tester);

      final fakeEngine = FakeAdSinkDnsEngine(
        desiredShieldActive: true,
        shieldActive: false,
      );

      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(vpnChannel, (MethodCall call) async {
        switch (call.method) {
          case 'isVpnActive':
            return false;
          case 'getNativeDesiredShieldState':
            return true;
          case 'getPendingInterruptionCause':
            return 'DNS shield was stopped by the system cleaner (Clear All / OneKeyClean). Tap Restart Shield to resume.';
          case 'startVpn':
            return false;
          default:
            return true;
        }
      });

      await tester.pumpWidget(AdSinkDnsApp(engine: fakeEngine));
      await tester.pumpAndSettle();

      expect(find.text('Unprotected'), findsOneWidget);
      expect(
        find.byKey(const Key('status_notification_banner')),
        findsOneWidget,
      );
    },
  );

  testWidgets(
    'Scenario 7 Case C: Notification Stop while UI dead is honored on reopen without banner',
    variant: TargetPlatformVariant.only(TargetPlatform.android),
    (WidgetTester tester) async {
      await configureMobileSurface(tester);

      final fakeEngine = FakeAdSinkDnsEngine(
        desiredShieldActive: true,
        shieldActive: false,
      );
      final calls = <MethodCall>[];

      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(vpnChannel, (MethodCall call) async {
        calls.add(call);
        switch (call.method) {
          case 'isVpnActive':
            return false;
          case 'getNativeDesiredShieldState':
            return false;
          case 'getPendingInterruptionCause':
            return null;
          default:
            return true;
        }
      });

      await tester.pumpWidget(AdSinkDnsApp(engine: fakeEngine));
      await tester.pumpAndSettle();

      expect(fakeEngine.stopProtectionCalls, greaterThanOrEqualTo(1));
      expect(calls.any((c) => c.method == 'startVpn'), isFalse);
      expect(find.text('Unprotected'), findsOneWidget);
      expect(find.byKey(const Key('status_notification_banner')), findsNothing);
    },
  );
}
