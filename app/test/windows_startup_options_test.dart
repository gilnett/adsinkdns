import 'dart:async';

import 'package:adsinkdns_app/main.dart';
import 'package:adsinkdns_app/src/rust/api/dto.dart';
import 'package:adsinkdns_app/src/rust/api/engine.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

class FakeWindowsStartupEngine implements AdSinkDnsEngine {
  FakeWindowsStartupEngine({
    this.desiredShieldActive = true,
    this.shieldActive = false,
    this.openInBackground = true,
    this.launchAtStartup = true,
    this.safesearchEnabled = true,
    this.extendedSafesearchEnabled = true,
    this.killSwitchArmed = false,
    this.screenOffCutoff = false,
    this.lanSyncEnabled = true,
    this.autoSyncEnabled = true,
    this.isAdminLocked = false,
    this.theme = ThemeModePreference.light,
  });

  bool desiredShieldActive;
  bool shieldActive;
  bool openInBackground;
  bool launchAtStartup;
  bool safesearchEnabled;
  bool extendedSafesearchEnabled;
  bool killSwitchArmed;
  bool screenOffCutoff;
  bool lanSyncEnabled;
  bool autoSyncEnabled;
  bool isAdminLocked;
  ThemeModePreference theme;

  int startProtectionCalls = 0;
  int stopProtectionCalls = 0;
  final List<bool> setOpenInBackgroundCalls = <bool>[];
  final List<bool> setLaunchAtStartupCalls = <bool>[];

  DashboardStateDto _buildDashboard() {
    return DashboardStateDto(
      shieldActive: shieldActive,
      status: shieldActive ? ProtectionStatus.active : ProtectionStatus.paused,
      dnsListenAddr: '127.0.0.1:53',
      totalQueries: 0,
      blockedQueries: 0,
      blockRatePct: 0.0,
      activeRulesCount: 420,
      activeListsCount: 4,
      uptimeSecs: 5,
      avgLatencyMs: 1.0,
      lanSyncEnabled: lanSyncEnabled,
      autoSyncEnabled: autoSyncEnabled,
      openInBackground: openInBackground,
      launchAtStartup: launchAtStartup,
      desiredShieldActive: desiredShieldActive,
      onboardingCompleted: true,
      isAdminLocked: isAdminLocked,
      safesearchEnabled: safesearchEnabled,
      extendedSafesearchEnabled: extendedSafesearchEnabled,
      killSwitchArmed: killSwitchArmed,
      screenOffCutoff: screenOffCutoff,
      theme: theme,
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
    shieldActive = true;
    desiredShieldActive = true;
  }

  @override
  Future<void> stopProtection() async {
    stopProtectionCalls++;
    shieldActive = false;
    desiredShieldActive = false;
  }

  @override
  Future<DashboardStateDto> setOpenInBackground({required bool enabled}) async {
    openInBackground = enabled;
    setOpenInBackgroundCalls.add(enabled);
    return _buildDashboard();
  }

  @override
  Future<DashboardStateDto> setLaunchAtStartup({required bool enabled}) async {
    launchAtStartup = enabled;
    setLaunchAtStartupCalls.add(enabled);
    return _buildDashboard();
  }

  @override
  Future<List<LanPeerDto>> listLanPeers() async => const <LanPeerDto>[];

  @override
  Future<List<LanPeerDto>?> waitLanPeersChanged({int timeoutMs = 25000}) {
    return Completer<List<LanPeerDto>?>().future;
  }

  @override
  Future<ConfigSyncExportDto> configSyncExport({
    bool includeSettings = true,
  }) async {
    return const ConfigSyncExportDto(
      syncCode: 'PS1:F=1,2,3,4;KS=0;SS=1;SC=0;TH=LIGHT;SIG=0000',
      qrJson: '{}',
      qrMatrixWidth: 21,
      qrMatrixModules: <bool>[],
      devName: 'Win-Desktop-Admin',
      ts: 1700000000,
      flags: 0x19,
      filterIds: <int>[1, 2, 3, 4],
      customFilterUrls: <String>[],
      customDomains: <String>[],
      lanIp: null,
      lanPort: null,
    );
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

void main() {
  const trayChannel = MethodChannel('com.adsinkdns.app/tray');

  group('PR 1: Windows Startup & Tray Persisted Options', () {
    testWidgets(
      'startedAtBoot with openInBackground=true starts protection, syncs tray/startup, and stays hidden in tray',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(1280, 800);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.reset);

        final trayCalls = <String, Object?>{};
        int restoreFromTrayCalls = 0;

        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(trayChannel, (MethodCall call) async {
          if (call.method == 'restoreFromTray') {
            restoreFromTrayCalls++;
            return true;
          }
          trayCalls[call.method] = call.arguments;
          return true;
        });
        addTearDown(() {
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
              .setMockMethodCallHandler(trayChannel, null);
        });

        final fakeEngine = FakeWindowsStartupEngine(
          desiredShieldActive: true,
          openInBackground: true,
          launchAtStartup: true,
          safesearchEnabled: true,
          extendedSafesearchEnabled: true,
          killSwitchArmed: false,
          screenOffCutoff: false,
          theme: ThemeModePreference.light,
        );

        await tester.pumpWidget(
          AdSinkDnsApp(engine: fakeEngine, startedAtBoot: true),
        );
        await tester.pump(const Duration(milliseconds: 250));

        expect(fakeEngine.startProtectionCalls, equals(1));
        expect(fakeEngine.stopProtectionCalls, equals(0));
        expect(trayCalls['setOpenInBackground'], equals(<String, Object?>{'enabled': true}));
        expect(trayCalls['setLaunchAtStartup'], equals(<String, Object?>{'enabled': true}));
        expect(
          restoreFromTrayCalls,
          equals(0),
          reason: 'App must remain hidden in tray when startedAtBoot && openInBackground',
        );
      },
      variant: const TargetPlatformVariant(<TargetPlatform>{TargetPlatform.windows}),
    );

    testWidgets(
      'startedAtBoot with openInBackground=false restores window and honors desiredShieldActive=false',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(1280, 800);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.reset);

        final trayCalls = <String, Object?>{};
        int restoreFromTrayCalls = 0;

        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(trayChannel, (MethodCall call) async {
          if (call.method == 'restoreFromTray') {
            restoreFromTrayCalls++;
            return true;
          }
          trayCalls[call.method] = call.arguments;
          return true;
        });
        addTearDown(() {
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
              .setMockMethodCallHandler(trayChannel, null);
        });

        final fakeEngine = FakeWindowsStartupEngine(
          desiredShieldActive: false,
          openInBackground: false,
          launchAtStartup: true,
        );

        await tester.pumpWidget(
          AdSinkDnsApp(engine: fakeEngine, startedAtBoot: true),
        );
        await tester.pump(const Duration(milliseconds: 250));

        expect(fakeEngine.startProtectionCalls, equals(0));
        expect(fakeEngine.stopProtectionCalls, equals(1));
        expect(trayCalls['setOpenInBackground'], equals(<String, Object?>{'enabled': false}));
        expect(
          restoreFromTrayCalls,
          equals(1),
          reason: 'Window must restore from tray when startedAtBoot && !openInBackground',
        );
      },
      variant: const TargetPlatformVariant(<TargetPlatform>{TargetPlatform.windows}),
    );

    testWidgets(
      'normal Windows launch with isAdminLocked=true enforces Admin Lock Screen immediately',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(1280, 800);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.reset);

        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(trayChannel, (MethodCall call) async => true);
        addTearDown(() {
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
              .setMockMethodCallHandler(trayChannel, null);
        });

        final fakeEngine = FakeWindowsStartupEngine(
          desiredShieldActive: true,
          isAdminLocked: true,
        );

        await tester.pumpWidget(
          AdSinkDnsApp(engine: fakeEngine, startedAtBoot: false),
        );
        await tester.pump(const Duration(milliseconds: 250));

        expect(fakeEngine.startProtectionCalls, equals(1));
        expect(find.textContaining('Unlock'), findsWidgets);
      },
      variant: const TargetPlatformVariant(<TargetPlatform>{TargetPlatform.windows}),
    );
  });
}
