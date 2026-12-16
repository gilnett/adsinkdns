import 'dart:async';

import 'package:adsinkdns_app/main.dart';
import 'package:adsinkdns_app/src/rust/api/dto.dart';
import 'package:adsinkdns_app/src/rust/api/engine.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

class FakeAndroidStartupEngine implements AdSinkDnsEngine {
  FakeAndroidStartupEngine({
    this.desiredShieldActive = true,
    this.shieldActive = false,
    this.launchAtStartup = true,
    this.androidNotificationsEnabled = false,
    this.safesearchEnabled = true,
    this.extendedSafesearchEnabled = true,
    this.killSwitchArmed = false,
    this.screenOffCutoff = false,
    this.deviceRole = 'user',
    this.lastSyncPeerName = 'Admin-PC',
    this.lanSyncEnabled = true,
    this.theme = ThemeModePreference.light,
  });

  bool desiredShieldActive;
  bool shieldActive;
  bool launchAtStartup;
  bool androidNotificationsEnabled;
  bool safesearchEnabled;
  bool extendedSafesearchEnabled;
  bool killSwitchArmed;
  bool screenOffCutoff;
  String deviceRole;
  String? lastSyncPeerName;
  bool lanSyncEnabled;
  ThemeModePreference theme;

  int startProtectionCalls = 0;
  int stopProtectionCalls = 0;

  DashboardStateDto _buildDashboard() {
    return DashboardStateDto(
      shieldActive: shieldActive,
      status: shieldActive ? ProtectionStatus.active : ProtectionStatus.paused,
      dnsListenAddr: '127.0.0.1:15353',
      totalQueries: 0,
      blockedQueries: 0,
      blockRatePct: 0.0,
      activeRulesCount: 420,
      activeListsCount: 4,
      uptimeSecs: 10,
      avgLatencyMs: 1.0,
      lanSyncEnabled: lanSyncEnabled,
      launchAtStartup: launchAtStartup,
      desiredShieldActive: desiredShieldActive,
      androidNotificationsEnabled: androidNotificationsEnabled,
      deviceRole: deviceRole,
      lastSyncPeerName: lastSyncPeerName,
      onboardingCompleted: true,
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
  Future<List<LanPeerDto>?> waitLanPeersChanged({int timeoutMs = 25000}) {
    return Completer<List<LanPeerDto>?>().future;
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

void main() {
  const vpnChannel = MethodChannel('com.adsinkdns.app/vpn');

  group('PR 2: Android Startup & Persisted Options Reconciliation', () {
    testWidgets(
      'reconciles launchAtStartup, notifications, VPN start, and paired-Admin Locked ON Wi-Fi Sync on startup',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.reset);

        final vpnCalls = <String, Object?>{};
        int startVpnCalls = 0;

        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(vpnChannel, (MethodCall call) async {
          vpnCalls[call.method] = call.arguments;
          switch (call.method) {
            case 'isVpnActive':
              return false;
            case 'getNativeDesiredShieldState':
              return true;
            case 'startVpn':
              startVpnCalls++;
              return true;
            case 'getPendingInterruptionCause':
              return null;
            case 'getKeepAliveStatus':
              return <String, Object?>{
                'alwaysOnVpn': true,
                'batteryUnrestricted': true,
              };
            default:
              return true;
          }
        });
        addTearDown(() {
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
              .setMockMethodCallHandler(vpnChannel, null);
        });

        final fakeEngine = FakeAndroidStartupEngine(
          desiredShieldActive: true,
          launchAtStartup: true,
          androidNotificationsEnabled: false,
          deviceRole: 'user',
          lastSyncPeerName: 'Admin-PC',
          lanSyncEnabled: true,
        );

        await tester.pumpWidget(AdSinkDnsApp(engine: fakeEngine));
        await tester.pump(const Duration(milliseconds: 250));

        expect(fakeEngine.startProtectionCalls, equals(1));
        expect(startVpnCalls, equals(1));
        expect(
          vpnCalls['setLaunchAtStartup'],
          equals(<String, Object?>{'enabled': true}),
        );
        expect(
          vpnCalls['setNotificationsEnabled'],
          equals(<String, Object?>{'enabled': false}),
        );

        // Navigate to Sync tab -> verify paired-User Wi-Fi Sync is Locked ON
        await tester.tap(find.byKey(const Key('nav_mob_sync')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('lan_sync_locked_badge')), findsOneWidget);
        expect(find.byKey(const Key('lan_sync_toggle')), findsNothing);
      },
      variant: const TargetPlatformVariant(<TargetPlatform>{TargetPlatform.android}),
    );

    testWidgets(
      'honors explicit notification Stop (nativeDesired=false) by stopping engine and VPN on startup',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.reset);

        int stopVpnCalls = 0;

        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(vpnChannel, (MethodCall call) async {
          switch (call.method) {
            case 'isVpnActive':
              return true;
            case 'getNativeDesiredShieldState':
              return false;
            case 'stopVpn':
              stopVpnCalls++;
              return true;
            case 'getPendingInterruptionCause':
              return null;
            case 'getKeepAliveStatus':
              return <String, Object?>{
                'alwaysOnVpn': false,
                'batteryUnrestricted': false,
              };
            default:
              return true;
          }
        });
        addTearDown(() {
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
              .setMockMethodCallHandler(vpnChannel, null);
        });

        final fakeEngine = FakeAndroidStartupEngine(
          desiredShieldActive: true,
          launchAtStartup: true,
          androidNotificationsEnabled: true,
        );

        await tester.pumpWidget(AdSinkDnsApp(engine: fakeEngine));
        await tester.pump(const Duration(milliseconds: 250));

        expect(fakeEngine.stopProtectionCalls, greaterThanOrEqualTo(1));
        expect(stopVpnCalls, equals(1));
      },
      variant: const TargetPlatformVariant(<TargetPlatform>{TargetPlatform.android}),
    );
  });
}
