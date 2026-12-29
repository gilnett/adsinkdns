import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'src/rust/api/dto.dart';
import 'src/rust/api/engine.dart';
import 'src/rust/frb_generated.dart';
import 'utils/github_release_updater.dart';

part 'state/engine_actions.dart';
part 'dialogs/onboarding_and_auth.dart';
part 'state/sync_and_settings_actions.dart';
part 'tabs/mobile_layout.dart';
part 'tabs/sync_and_settings_tabs.dart';
part 'tabs/desktop_layout.dart';
part 'tabs/desktop_tabs.dart';
part 'tabs/v030_extra_cards.dart';
part 'widgets/common_controls.dart';
part 'widgets/painters.dart';

/// Builds the elevated PowerShell script that routes Windows active network
/// adapters strictly through the local AdSinkDNS loopback listener
/// (`127.0.0.1` IPv4 and `::1` IPv6) with zero external fallback DNS servers,
/// or restores DHCP DNS when disabled.
@visibleForTesting
String buildWindowsSystemDnsScript({required bool enable}) {
  return enable
      ? r'''
$adapters = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' }
foreach ($a in $adapters) {
    Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses @('127.0.0.1','::1') -ErrorAction SilentlyContinue
    & "$env:SystemRoot\System32\netsh.exe" interface ipv4 set dnsservers name="$($a.Name)" static 127.0.0.1 primary validate=no | Out-Null
    & "$env:SystemRoot\System32\netsh.exe" interface ipv6 set dnsservers name="$($a.Name)" static ::1 primary validate=no | Out-Null
}
Clear-DnsClientCache -ErrorAction SilentlyContinue
& "$env:SystemRoot\System32\ipconfig.exe" /flushdns | Out-Null
'''
      : r'''
$adapters = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' }
foreach ($a in $adapters) {
    Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ResetServerAddresses -ErrorAction SilentlyContinue
    & "$env:SystemRoot\System32\netsh.exe" interface ipv4 set dnsservers name="$($a.Name)" dhcp | Out-Null
    & "$env:SystemRoot\System32\netsh.exe" interface ipv6 set dnsservers name="$($a.Name)" dhcp | Out-Null
}
Clear-DnsClientCache -ErrorAction SilentlyContinue
& "$env:SystemRoot\System32\ipconfig.exe" /flushdns | Out-Null
''';
}

Future<void> main(List<String> args) async {
  WidgetsFlutterBinding.ensureInitialized();
  final startedAtBoot = args.contains('--startup');
  AdSinkDnsEngine? engine;
  String? resolvedBaseDir;
  try {
    await RustLib.init();
    var baseDir = Directory.systemTemp.path;
    if (!kIsWeb && defaultTargetPlatform == TargetPlatform.android) {
      try {
        final filesPath = await const MethodChannel('com.adsinkdns.app/vpn')
            .invokeMethod<String>('getDataDir');
        if (filesPath != null && filesPath.trim().isNotEmpty) {
          baseDir = filesPath.trim();
        }
      } catch (_) {}
    } else if (!kIsWeb && defaultTargetPlatform == TargetPlatform.windows) {
      final localAppData = Platform.environment['LOCALAPPDATA'];
      if (localAppData != null && localAppData.trim().isNotEmpty) {
        baseDir = '${localAppData.trim()}${Platform.pathSeparator}AdSinkDNS';
      }
    } else if (!kIsWeb && defaultTargetPlatform == TargetPlatform.macOS) {
      try {
        final supportPath =
            await const MethodChannel('com.adsinkdns.app/startup')
                .invokeMethod<String>('getDataDir');
        if (supportPath != null && supportPath.trim().isNotEmpty) {
          baseDir = supportPath.trim();
        }
      } catch (_) {}
    }
    resolvedBaseDir = baseDir;
    final dataDir = '$baseDir${Platform.pathSeparator}adsinkdns_runtime';
    final targetDir = Directory(dataDir);
    targetDir.createSync(recursive: true);
    final legacyDir = Directory(
      '${Directory.systemTemp.path}${Platform.pathSeparator}adsinkdns_runtime',
    );
    if (legacyDir.path != targetDir.path &&
        legacyDir.existsSync() &&
        !File('$dataDir${Platform.pathSeparator}v02_config.json').existsSync()) {
      try {
        for (final entity in legacyDir.listSync(recursive: false)) {
          if (entity is File) {
            final fileName =
                entity.uri.pathSegments.isNotEmpty ? entity.uri.pathSegments.last : '';
            if (fileName.isNotEmpty) {
              final dest = File('$dataDir${Platform.pathSeparator}$fileName');
              if (!dest.existsSync()) {
                entity.copySync(dest.path);
              }
            }
          }
        }
      } catch (_) {}
    }
    // On Android, the isolated :vpn process hosts the Rust DNS server on 127.0.0.1:15353
    // via JNI (VpnRustBridge), so the Flutter UI engine uses dnsPort: 0 (config/sync only).
    final isAndroid = !kIsWeb && defaultTargetPlatform == TargetPlatform.android;
    engine = await AdSinkDnsEngine.init(
      dataDir: dataDir,
      deviceName: 'AdSinkDNS-Local',
      dnsPort: isAndroid ? 0 : 15353,
    );
  } catch (_) {
    engine = null;
  }
  runApp(
    AdSinkDnsApp(
      engine: engine,
      filesDir: resolvedBaseDir,
      startedAtBoot: startedAtBoot,
    ),
  );
}

enum AdSinkDnsTab {
  home,
  logs,
  filters,
  sync,
  settings,
}

enum LogFilterMode {
  all,
  blocked,
  allowed,
}

enum SyncApplyMode {
  merge,
  replace,
}

class AdSinkDnsApp extends StatefulWidget {
  const AdSinkDnsApp({
    super.key,
    this.engine,
    this.filesDir,
    this.startedAtBoot = false,
  });

  final AdSinkDnsEngine? engine;
  final String? filesDir;
  final bool startedAtBoot;

  @override
  State<AdSinkDnsApp> createState() => _AdSinkDnsAppState();
}


const MethodChannel _vpnChannel = MethodChannel('com.adsinkdns.app/vpn');
const EventChannel _vpnMetricsChannel =
    EventChannel('com.adsinkdns.app/vpn_metrics');
const MethodChannel _qrCameraChannel =
    MethodChannel('com.adsinkdns.app/qr_camera');
const EventChannel _qrCameraFramesChannel =
    EventChannel('com.adsinkdns.app/qr_camera/frames');
const MethodChannel _trayChannel = MethodChannel('com.adsinkdns.app/tray');
const MethodChannel _startupChannel =
    MethodChannel('com.adsinkdns.app/startup');

const Color _greenMain = Color(0xFF28C752);
const Color _greenPill = Color(0xFF1F6B34);
const Color _redBlock = Color(0xFFF25F5C);
const Color _blueStat = Color(0xFF388BFD);
const Color _purpleStat = Color(0xFFA371F7);
const Color _amberStat = Color(0xFFE3B341);

const List<String> _sampleBlockedDomains = <String>[
  'pagead2.googlesyndication.com',
  'ads-api.twitter.com',
  'vortex.data.microsoft.com',
  'graph.facebook.com',
  'telemetry.mozilla.org',
];

const Map<int, int> _catalogEstimatedRules = <int, int>{
  1: 420,
  2: 43500,
  3: 76100,
  4: 190000,
  5: 18500,
  6: 215000,
  7: 260000,
  8: 3700,
  9: 12000,
  10: 9500,
  11: 6800,
  12: 4200,
  13: 5100,
  14: 32000,
};

const Map<int, String> _catalogDescriptions = <int, String>{
  1: 'Built-in offline engine · Zero Wi-Fi required',
  2: '43.5K rules · Blocks tracking scripts & telemetry',
  3: '76.1K rules · Unified hosts (ads & malware)',
  4: '190.0K rules · Comprehensive mobile & desktop ad block',
  5: '18.5K rules · Phishing & malicious domain guard',
  6: '215.0K rules · HaGeZi Multi PRO ads & trackers',
  7: '260.0K rules · OISD Big balanced blocklist',
  8: '3.7K rules · Lightweight ad & tracking servers',
  9: '12.0K rules · Office & telemetry tracker shield',
  10: '9.5K rules · URLHaus active malware domains',
  11: '6.8K rules · Windows & OS spy/telemetry guard',
  12: '4.2K rules · Smart TV & IoT telemetry shield',
  13: '5.1K rules · Social media tracker shield (Opt-In)',
  14: '32.0K rules · Adult & gambling family shield (Opt-In)',
};

class _AdSinkDnsAppState extends State<AdSinkDnsApp>
    with WidgetsBindingObserver {
  void _updateState(VoidCallback fn) => setState(fn);

  final GlobalKey<NavigatorState> _navigatorKey = GlobalKey<NavigatorState>();
  AdSinkDnsTab _currentTab = AdSinkDnsTab.home;
  LogFilterMode _logFilter = LogFilterMode.all;
  bool _sidebarCollapsed = false;

  ThemeModePreference _theme = ThemeModePreference.dark;
  bool _shieldActive = true;
  bool _lanSyncEnabled = false;
  bool _autoSyncEnabled = false;
  bool _openInBackground = false;
  bool _launchAtStartup = false;
  bool _alwaysOnVpnEnabled = false;
  bool _batteryUnrestricted = false;
  bool _androidNotificationsEnabled = true;
  String _deviceRole = 'admin';
  String _deviceId = '';
  String _userLinkMode = 'standalone';
  bool _isAdminLocked = false;
  bool _engineStateLoaded = false;
  bool _onboardingCompleted = true;
  int _onboardingStep = 0;
  String _onboardingRole = 'user';
  String _onboardingAdminSubMode = 'create';
  bool _onboardingRememberUnlock = false;
  bool _extendedSafeSearchEnabled = false;
  bool _showManualSyncCode = false;
  final List<String> _syncActivityLog = <String>[];
  int? _lastSyncAtUnix;
  String? _lastSyncPeerName;
  bool _needsSync = false;
  List<LanPeerDto> _lanPeers = const <LanPeerDto>[];
  final Map<String, int> _peerLastSyncAtUnix = <String, int>{};
  bool _isSendingLanSync = false;
  bool _isAutoSyncing = false;
  bool _autoDetectLanPeers = true;
  bool _lanPeerWatcherActive = false;
  String? _lastVpnSyncedConfigHash;
  String? _lastAppliedConfigHash;
  bool _killSwitchArmed = true;
  bool _screenOffCutoff = true;
  bool _safeSearchEnabled = true;
  bool _syncIncludeSettings = true;
  bool _pcQrCodeAuthorized = false;

  String _appVersion = '0.3.0';
  String _deviceName = 'AdSinkDNS';
  String _dnsListenAddr = '127.0.0.1:15353';
  int _totalQueries = 485;
  int _blockedQueries = 142;
  double _avgLatencyMs = 1.1;
  int _uptimeSecs = 1392;
  bool _systemDnsRouted = false;

  late List<FilterCatalogEntryDto> _filterCatalog;
  late List<CustomFilterUrlDto> _customFilterUrls;
  late List<CustomDomainRuleDto> _customDomains;
  List<String> _allowlistDomains = <String>[];
  late List<RecentDnsQueryDto> _recentLogs;

  String _syncCodePs1 =
      'PS1:F=1,2,3,4;U=https://adaway.org/hosts.txt;KS=1;SS=1;TH=DARK;SIG=9f8a7c2e4b10d3f1';
  int _qrMatrixWidth = 0;
  List<bool> _qrMatrixModules = const <bool>[];

  ConfigSyncInspectDto? _inspectedSyncPayload;
  String? _statusBannerMessage;
  bool _statusBannerIsError = false;
  StreamSubscription<dynamic>? _vpnMetricsSub;
  StreamSubscription<dynamic>? _qrFramesSub;
  bool _isDecodingQrFrame = false;
  bool _isRefreshingDashboard = false;

  final TextEditingController _customFilterInputController =
      TextEditingController(text: 'https://adaway.org/hosts.txt');
  final TextEditingController _pcCustomRuleController =
      TextEditingController(text: 'ads.example-tracker.com');
  final TextEditingController _dnsLookupController =
      TextEditingController(text: 'doubleclick.net');
  final TextEditingController _syncCodeController = TextEditingController();
  final TextEditingController _pasteSyncCodeController =
      TextEditingController();
  final TextEditingController _deviceNameController = TextEditingController();
  final TextEditingController _adminEmailController = TextEditingController();
  final TextEditingController _adminPasswordController =
      TextEditingController();
  final TextEditingController _adminPasswordConfirmController =
      TextEditingController();
  final TextEditingController _unlockPasswordController =
      TextEditingController();
  final TextEditingController _elevEmailController = TextEditingController();
  final TextEditingController _elevPasswordController = TextEditingController();
  final TextEditingController _elevCode2faController = TextEditingController();
  final TextEditingController _elevApprovalJsonController =
      TextEditingController();
  final TextEditingController _elevRequestJsonController =
      TextEditingController();
  final TextEditingController _allowlistInputController =
      TextEditingController();
  String _pendingElevEphemeralSk = '';
  String _pendingElevRequestJson = '';
  bool _isCheckingUpdates = false;
  String? _updateCheckStatus;

  int _sampleBlockedIdx = 0;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _initDefaultCatalogAndLogs();
    _syncCodeController.text = _syncCodePs1;
    _bindEngine(widget.engine);
    unawaited(_refreshAndroidKeepAliveStatus());
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed) {
      _attachVpnMetricsStream();
      unawaited(_refreshAndroidKeepAliveStatus());
      unawaited(_syncAndroidVpnActiveState());
      unawaited(_refreshDashboardOnce());
    } else if (state == AppLifecycleState.paused ||
        state == AppLifecycleState.inactive ||
        state == AppLifecycleState.hidden ||
        state == AppLifecycleState.detached) {
      _detachVpnMetricsStream();
    }
  }

  Future<void> _syncAndroidVpnActiveState() async {
    if (kIsWeb || defaultTargetPlatform != TargetPlatform.android) return;
    try {
      final active =
          await _vpnChannel.invokeMethod<bool>('isVpnActive') ?? false;
      if (mounted && active != _shieldActive) {
        setState(() => _shieldActive = active);
      }
    } catch (_) {}
  }

  void _initDefaultCatalogAndLogs() {
    _filterCatalog = <FilterCatalogEntryDto>[
      const FilterCatalogEntryDto(
        id: 1,
        name: 'AdSinkDNS Core',
        url: 'builtin://adsinkdns-core',
        rulesCount: 420,
        enabled: true,
      ),
      const FilterCatalogEntryDto(
        id: 2,
        name: 'EasyPrivacy',
        url: 'https://easylist.to/easylist/easyprivacy.txt',
        rulesCount: 43500,
        enabled: true,
      ),
      const FilterCatalogEntryDto(
        id: 3,
        name: 'StevenBlack Unified Hosts',
        url: 'https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts',
        rulesCount: 76100,
        enabled: true,
      ),
      const FilterCatalogEntryDto(
        id: 4,
        name: 'AdGuard DNS Filter',
        url: 'https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt',
        rulesCount: 190000,
        enabled: true,
      ),
      const FilterCatalogEntryDto(
        id: 5,
        name: 'Phishing Army',
        url: 'https://phishing.army/download/phishing_army_blocklist.txt',
        rulesCount: 18500,
        enabled: false,
      ),
    ];

    _customFilterUrls = <CustomFilterUrlDto>[
      const CustomFilterUrlDto(
        url: 'https://adaway.org/hosts.txt',
        enabled: true,
        rulesCount: 8400,
      ),
    ];

    _customDomains = <CustomDomainRuleDto>[
      const CustomDomainRuleDto(
        domain: 'telemetry.custom-app.io',
        enabled: true,
      ),
    ];

    _recentLogs = <RecentDnsQueryDto>[
      const RecentDnsQueryDto(
        timestampMs: 1700000004000,
        timestampHms: '13:52:14',
        qtype: 'A',
        domain: 'googleads.g.doubleclick.net',
        latencyMs: 1,
        blocked: true,
        ruleTag: 'REF #1 · AdSinkDNS Core Ads',
        resolvedIp: '0.0.0.0',
      ),
      const RecentDnsQueryDto(
        timestampMs: 1700000003000,
        timestampHms: '13:52:10',
        qtype: 'AAAA',
        domain: 'vortex.data.microsoft.com',
        latencyMs: 1,
        blocked: true,
        ruleTag: 'REF #2 · EasyPrivacy',
        resolvedIp: '::',
      ),
      const RecentDnsQueryDto(
        timestampMs: 1700000002000,
        timestampHms: '13:52:02',
        qtype: 'A',
        domain: 'app-measurement.com',
        latencyMs: 1,
        blocked: true,
        ruleTag: 'REF #1 · AdSinkDNS Core Ads',
        resolvedIp: '0.0.0.0',
      ),
      const RecentDnsQueryDto(
        timestampMs: 1700000001000,
        timestampHms: '13:51:58',
        qtype: 'A',
        domain: 'github.com',
        latencyMs: 16,
        blocked: false,
        ruleTag: 'Upstream Allowed',
        resolvedIp: '140.82.121.4',
      ),
    ];
  }

  @override
  void didUpdateWidget(covariant AdSinkDnsApp oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.engine != widget.engine) {
      _detachVpnMetricsStream();
      _bindEngine(widget.engine);
    }
  }

  Future<void> _bindEngine(AdSinkDnsEngine? eng) async {
    _detachVpnMetricsStream();
    if (eng == null) return;

    // When attached to a real native engine, start counters at 0 (0.0% block rate)
    setState(() {
      _totalQueries = 0;
      _blockedQueries = 0;
      _recentLogs = <RecentDnsQueryDto>[];
    });

    await _reconcilePersistedRuntimeState(eng);
    await _refreshDashboardOnce();
    _attachVpnMetricsStream();
    _startLanPeerEventLoop();
  }

  void _selectTab(AdSinkDnsTab tab) {
    setState(() => _currentTab = tab);
    if (tab == AdSinkDnsTab.sync && _lanSyncEnabled) {
      if (!_isUserRole && _autoDetectLanPeers) {
        unawaited(_refreshLanPeers());
      } else if (_isUserRole) {
        unawaited(_refreshDashboardOnce());
      }
      _startLanPeerEventLoop();
    }
  }

  void _startLanPeerEventLoop() {
    if (_lanPeerWatcherActive) return;
    final eng = widget.engine;
    if (eng == null || !_lanSyncEnabled) {
      return;
    }
    if (!_isUserRole && !_autoDetectLanPeers) {
      return;
    }
    _lanPeerWatcherActive = true;
    unawaited(_runLanPeerEventLoop(eng));
  }

  Future<void> _runLanPeerEventLoop(AdSinkDnsEngine eng) async {
    try {
      while (mounted &&
          widget.engine == eng &&
          _lanSyncEnabled &&
          (_isUserRole || _autoDetectLanPeers)) {
        final peers = await eng.waitLanPeersChanged(timeoutMs: 25000);
        if (!mounted || widget.engine != eng) break;
        if (_isUserRole) {
          await _refreshDashboardOnce();
        } else if (peers != null) {
          final changedPeers = peers.length != _lanPeers.length ||
              peers.asMap().entries.any(
                    (e) =>
                        e.value.devId != _lanPeers[e.key].devId ||
                        e.value.devName != _lanPeers[e.key].devName ||
                        e.value.ip != _lanPeers[e.key].ip,
                  );
          if (changedPeers) {
            setState(() {
              _lanPeers = peers;
            });
          }
          if (_autoSyncEnabled && _needsSync && peers.isNotEmpty) {
            await _triggerAutoSyncIfNeeded();
          }
        }
      }
    } catch (_) {
      // Stop watcher cleanly on engine shutdown or widget disposal.
    } finally {
      _lanPeerWatcherActive = false;
    }
  }

  /// Restores the exact persisted enabled/disabled state across normal close,
  /// OS boot/reboot, and abrupt crash/kill recovery.
  Future<void> _reconcilePersistedRuntimeState(AdSinkDnsEngine eng) async {
    DashboardStateDto? dash;
    try {
      dash = await eng.getDashboardState();
    } catch (_) {
      return;
    }
    if (!mounted) return;

    setState(() {
      _engineStateLoaded = true;
      _applyDashboardDto(dash!);
    });

    final isAndroid = !kIsWeb && defaultTargetPlatform == TargetPlatform.android;
    final isWindows = !kIsWeb && defaultTargetPlatform == TargetPlatform.windows;
    final isMacOS = !kIsWeb && defaultTargetPlatform == TargetPlatform.macOS;

    bool desiredActive = dash.desiredShieldActive;

    if (isAndroid) {
      try {
        final vpnActive =
            await _vpnChannel.invokeMethod<bool>('isVpnActive') ?? false;
        final nativeDesired = await _vpnChannel
                .invokeMethod<bool>('getNativeDesiredShieldState') ??
            desiredActive;

        // If user explicitly tapped Stop in the notification while UI was closed,
        // honor that explicit stop and keep Rust desired state in sync.
        if (!nativeDesired && desiredActive) {
          desiredActive = false;
          await eng.stopProtection();
        }

        await _vpnChannel.invokeMethod<bool>(
          'setLaunchAtStartup',
          <String, Object?>{'enabled': dash.launchAtStartup},
        );
        await _vpnChannel.invokeMethod<bool>(
          'setNotificationsEnabled',
          <String, Object?>{'enabled': dash.androidNotificationsEnabled},
        );

        final pendingInterruption = await _vpnChannel
            .invokeMethod<String>('getPendingInterruptionCause');

        if (desiredActive) {
          await eng.startProtection();
          bool shieldNowActive = vpnActive;
          bool startFailed = false;
          if (!vpnActive) {
            try {
              shieldNowActive = await _vpnChannel.invokeMethod<bool>(
                    'startVpn',
                    <String, Object?>{'dnsPort': 15353},
                  ) ??
                  false;
              if (!shieldNowActive) startFailed = true;
            } catch (_) {
              shieldNowActive = false;
              startFailed = true;
            }
          }
          if (mounted) {
            setState(() {
              _shieldActive = shieldNowActive;
              if (shieldNowActive) {
                _statusBannerMessage = null;
                _statusBannerIsError = false;
              }
            });
            if (startFailed) {
              final fallbackMsg = (pendingInterruption != null &&
                      pendingInterruption.isNotEmpty)
                  ? pendingInterruption
                  : 'VPN permission was not granted';
              _showStatusBanner(fallbackMsg, isError: true);
            }
          }
        } else {
          await eng.stopProtection();
          if (vpnActive) {
            await _vpnChannel.invokeMethod<bool>('stopVpn');
          }
          if (mounted) {
            setState(() {
              _shieldActive = false;
              _statusBannerMessage = null;
              _statusBannerIsError = false;
            });
          }
        }
      } catch (_) {}
    } else if (isWindows || isMacOS) {
      try {
        if (desiredActive) {
          await eng.startProtection();
        } else {
          await eng.stopProtection();
        }
        if (mounted) {
          setState(() => _shieldActive = desiredActive);
        }
        await _trayChannel.invokeMethod<void>(
          'setOpenInBackground',
          <String, Object?>{'enabled': dash.openInBackground},
        );
        final startupChan = isMacOS ? _startupChannel : _trayChannel;
        await startupChan.invokeMethod<void>(
          'setLaunchAtStartup',
          <String, Object?>{'enabled': dash.launchAtStartup},
        );
        if (widget.startedAtBoot && !dash.openInBackground) {
          await _trayChannel.invokeMethod<void>('restoreFromTray');
        }
        if (isWindows) {
          unawaited(_checkWindowsSystemDnsState());
        }
      } catch (_) {}
    }
  }

  String _windowsSystem32Binary(String relativePath) {
    final sysRoot = Platform.environment['SystemRoot'] ?? r'C:\Windows';
    return '$sysRoot\\System32\\$relativePath';
  }

  Future<void> _checkWindowsSystemDnsState() async {
    if (kIsWeb || defaultTargetPlatform != TargetPlatform.windows) return;
    try {
      final res = await Process.run(
        _windowsSystem32Binary('ipconfig.exe'),
        const <String>['/all'],
      );
      final out = res.stdout.toString();
      final routed = RegExp(r'\b127\.0\.0\.1\b').hasMatch(out);
      if (mounted) {
        setState(() {
          _systemDnsRouted = routed;
        });
      }
    } catch (_) {}
  }

  Future<void> _toggleWindowsSystemDns() async {
    if (kIsWeb || defaultTargetPlatform != TargetPlatform.windows) {
      setState(() {
        _systemDnsRouted = !_systemDnsRouted;
      });
      return;
    }

    final targetEnable = !_systemDnsRouted;
    final scriptBody = buildWindowsSystemDnsScript(enable: targetEnable);

    final utf16LeBytes = <int>[];
    for (final unit in scriptBody.codeUnits) {
      utf16LeBytes.add(unit & 0xFF);
      utf16LeBytes.add((unit >> 8) & 0xFF);
    }
    final encodedCmd = base64Encode(utf16LeBytes);
    final psExe = _windowsSystem32Binary(r'WindowsPowerShell\v1.0\powershell.exe');
    final escapedPsExe = psExe.replaceAll("'", "''");

    try {
      await Process.run(
        psExe,
        <String>[
          '-NoProfile',
          '-ExecutionPolicy',
          'Bypass',
          '-Command',
          "Start-Process -FilePath '$escapedPsExe' -Verb RunAs -WindowStyle Hidden -Wait -ArgumentList '-NoProfile -NonInteractive -EncodedCommand $encodedCmd'",
        ],
      );
      await _checkWindowsSystemDnsState();
      if (_systemDnsRouted == targetEnable) {
        _showStatusBanner(
          targetEnable
              ? 'Windows System DNS routed to 127.0.0.1:53 (Disable DoH in browser settings if enabled)'
              : 'Windows System DNS restored to automatic DHCP',
        );
      } else {
        _showStatusBanner(
          'Windows System DNS change was cancelled or requires Administrator approval',
          isError: true,
        );
      }
    } catch (e) {
      _showStatusBanner(
        'Could not update Windows System DNS: $e',
        isError: true,
      );
    }
  }

  void _attachVpnMetricsStream() {
    if (kIsWeb || defaultTargetPlatform != TargetPlatform.android) return;
    if (widget.engine == null || _vpnMetricsSub != null) return;
    try {
      _vpnMetricsSub = _vpnMetricsChannel.receiveBroadcastStream().listen(
        (dynamic event) {
          if (event is String) {
            _applyAndroidVpnMetricsJson(event);
          }
        },
        onError: (_) {},
      );
    } catch (_) {}
  }

  void _detachVpnMetricsStream() {
    _vpnMetricsSub?.cancel();
    _vpnMetricsSub = null;
  }

  Future<void> _refreshDashboardOnce() async {
    final eng = widget.engine;
    if (eng == null || _isRefreshingDashboard || !mounted) return;
    _isRefreshingDashboard = true;
    try {
      final dash = await eng.getDashboardState();
      if (!mounted) return;
      int catalogRulesSum = 0;
      for (final c in dash.filterCatalog) {
        catalogRulesSum += c.rulesCount;
      }
      int currentRulesSum = 0;
      for (final c in _filterCatalog) {
        currentRulesSum += c.rulesCount;
      }
      final firstTopTs = dash.recentLogs.isNotEmpty
          ? dash.recentLogs.first.timestampMs
          : 0;
      final curTopTs = _recentLogs.isNotEmpty
          ? _recentLogs.first.timestampMs
          : 0;
      final changed = dash.totalQueries != _totalQueries ||
          dash.blockedQueries != _blockedQueries ||
          dash.recentLogs.length != _recentLogs.length ||
          firstTopTs != curTopTs ||
          dash.activeListsCount != _activeListsCount ||
          dash.uptimeSecs != _uptimeSecs ||
          dash.dnsListenAddr != _dnsListenAddr ||
          dash.lastSyncAtUnix != _lastSyncAtUnix ||
          dash.lastSyncPeerName != _lastSyncPeerName ||
          dash.needsSync != _needsSync ||
          dash.onboardingCompleted != _onboardingCompleted ||
          dash.deviceRole != _deviceRole ||
          dash.isAdminLocked != _isAdminLocked ||
          dash.userLinkMode != _userLinkMode ||
          dash.extendedSafesearchEnabled != _extendedSafeSearchEnabled ||
          dash.deviceName != _deviceName ||
          dash.customFilterUrls.length != _customFilterUrls.length ||
          dash.customDomains.length != _customDomains.length ||
          dash.configHash != _lastAppliedConfigHash ||
          dash.theme != _theme ||
          dash.killSwitchArmed != _killSwitchArmed ||
          dash.screenOffCutoff != _screenOffCutoff ||
          dash.safesearchEnabled != _safeSearchEnabled ||
          catalogRulesSum != currentRulesSum;
      final syncAdvancedOnUser = _isUserRole &&
          dash.lastSyncAtUnix != null &&
          dash.lastSyncAtUnix! > 0 &&
          dash.lastSyncAtUnix != _lastSyncAtUnix;
      if (changed) {
        setState(() {
          _applyDashboardDto(dash);
        });
      }
      if (syncAdvancedOnUser && mounted) {
        final adminLabel = (dash.lastSyncPeerName != null &&
                dash.lastSyncPeerName!.isNotEmpty)
            ? dash.lastSyncPeerName!
            : 'Admin';
        _showStatusBanner('Synced from $adminLabel');
      }
      if (!kIsWeb && defaultTargetPlatform == TargetPlatform.android) {
        if (dash.configHash.isNotEmpty) {
          if (_lastVpnSyncedConfigHash != null &&
              _lastVpnSyncedConfigHash != dash.configHash &&
              _shieldActive) {
            _vpnChannel.invokeMethod<bool>('reloadVpnConfig').ignore();
          }
          _lastVpnSyncedConfigHash = dash.configHash;
        }
      }
      if (!_isUserRole && _lanSyncEnabled && _autoDetectLanPeers) {
        final peers = await eng.listLanPeers();
        if (mounted) {
          final changedPeers = peers.length != _lanPeers.length ||
              peers.asMap().entries.any(
                    (e) =>
                        e.value.devId != _lanPeers[e.key].devId ||
                        e.value.devName != _lanPeers[e.key].devName ||
                        e.value.ip != _lanPeers[e.key].ip,
                  );
          if (changedPeers) {
            setState(() {
              _lanPeers = peers;
            });
          }
        }
      }
      if (!_isUserRole &&
          _autoSyncEnabled &&
          _lanSyncEnabled &&
          _needsSync &&
          !_isAutoSyncing &&
          !_isSendingLanSync) {
        unawaited(_triggerAutoSyncIfNeeded());
      }
      if (_qrMatrixWidth == 0) {
        final exported = await eng.configSyncExport(
          includeSettings: _syncIncludeSettings,
        );
        if (mounted) {
          setState(() {
            _applyExportDto(exported);
          });
        }
      }
    } catch (_) {
    } finally {
      _isRefreshingDashboard = false;
    }
  }

  void _applyAndroidVpnMetricsJson(String raw) {
    if (!mounted || raw.length < 4) return;
    try {
      final decoded = jsonDecode(raw);
      if (decoded is! Map<String, dynamic>) return;

      final total = (decoded['total_queries'] as num?)?.toInt() ?? _totalQueries;
      final blocked = (decoded['blocked_queries'] as num?)?.toInt() ?? _blockedQueries;
      final avgLatency = (decoded['avg_latency_ms'] as num?)?.toDouble() ?? _avgLatencyMs;
      final uptime = (decoded['uptime_secs'] as num?)?.toInt() ?? _uptimeSecs;
      final rawLogs = decoded['recent_logs'];
      final parsedLogs = <RecentDnsQueryDto>[];
      if (rawLogs is List) {
        for (final item in rawLogs) {
          if (item is Map<String, dynamic>) {
            parsedLogs.add(
              RecentDnsQueryDto(
                timestampMs: (item['timestamp_ms'] as num?)?.toInt() ?? 0,
                timestampHms: (item['timestamp_hms'] as String?) ?? '',
                qtype: (item['qtype'] as String?) ?? 'A',
                domain: (item['domain'] as String?) ?? '',
                latencyMs: (item['latency_ms'] as num?)?.toInt() ?? 0,
                blocked: (item['blocked'] as bool?) ?? false,
                ruleTag: (item['rule_tag'] as String?) ?? '',
                resolvedIp: (item['resolved_ip'] as String?) ?? '',
              ),
            );
          }
        }
      }

      final topTs = parsedLogs.isNotEmpty ? parsedLogs.first.timestampMs : 0;
      final curTs = _recentLogs.isNotEmpty ? _recentLogs.first.timestampMs : 0;
      if (total != _totalQueries ||
          blocked != _blockedQueries ||
          parsedLogs.length != _recentLogs.length ||
          topTs != curTs ||
          uptime != _uptimeSecs) {
        setState(() {
          _totalQueries = total;
          _blockedQueries = blocked;
          _avgLatencyMs = avgLatency;
          if (uptime > 0) _uptimeSecs = uptime;
          _recentLogs = parsedLogs;
        });
      }
    } catch (_) {}
  }

  void _applyDashboardDto(DashboardStateDto dash) {
    final isAndroid = !kIsWeb && defaultTargetPlatform == TargetPlatform.android;
    if (isAndroid) {
      // On Android, _shieldActive reflects the VPN tunnel state toggled by the user
    } else {
      _shieldActive =
          dash.shieldActive || dash.status == ProtectionStatus.active;
    }
    _appVersion = dash.appVersion.isNotEmpty ? dash.appVersion : _appVersion;
    if (dash.deviceName.isNotEmpty) {
      _deviceName = dash.deviceName;
      final isDefaultPlaceholder =
          _deviceName == 'AdSinkDNS' || _deviceName == 'AdSinkDNS-Local';
      if (!isDefaultPlaceholder && _deviceNameController.text.isEmpty) {
        _deviceNameController.text = _deviceName;
      }
    }
    _dnsListenAddr = isAndroid ? '127.0.0.1:15353' : dash.dnsListenAddr;
    if (!isAndroid) {
      _totalQueries = dash.totalQueries;
      _blockedQueries = dash.blockedQueries;
      _avgLatencyMs = dash.avgLatencyMs;
      if (dash.uptimeSecs > 0) {
        _uptimeSecs = dash.uptimeSecs;
      }
    }
    _lanSyncEnabled = dash.lanSyncEnabled;
    _autoSyncEnabled = dash.autoSyncEnabled;
    _openInBackground = dash.openInBackground;
    _launchAtStartup = dash.launchAtStartup;
    _androidNotificationsEnabled = dash.androidNotificationsEnabled;
    _deviceRole = dash.deviceRole;
    _deviceId = dash.deviceId;
    _userLinkMode = dash.userLinkMode;
    _isAdminLocked = dash.isAdminLocked;
    _onboardingCompleted = dash.onboardingCompleted;
    final prevSyncAt = _lastSyncAtUnix;
    _lastSyncAtUnix = dash.lastSyncAtUnix;
    _lastSyncPeerName = dash.lastSyncPeerName;
    if (dash.lastSyncAtUnix != null &&
        dash.lastSyncAtUnix! > 0 &&
        dash.lastSyncAtUnix != prevSyncAt &&
        _isUserRole) {
      final adminLabel =
          (dash.lastSyncPeerName != null && dash.lastSyncPeerName!.isNotEmpty)
              ? dash.lastSyncPeerName!
              : 'Admin';
      _recordSyncActivityAt(dash.lastSyncAtUnix!, 'Synced from $adminLabel');
    }
    _needsSync = dash.needsSync;
    _safeSearchEnabled = dash.safesearchEnabled;
    _extendedSafeSearchEnabled = dash.extendedSafesearchEnabled;
    if (Platform.isWindows || Platform.isMacOS) {
      _trayChannel.invokeMethod<void>(
        'setOpenInBackground',
        <String, Object?>{'enabled': _openInBackground},
      ).ignore();
    }
    _killSwitchArmed = dash.killSwitchArmed;
    _screenOffCutoff = dash.screenOffCutoff;
    _theme = dash.theme;
    _lastAppliedConfigHash = dash.configHash;
    if (dash.filterCatalog.isNotEmpty) {
      _filterCatalog = List<FilterCatalogEntryDto>.from(dash.filterCatalog);
    }
    _customFilterUrls = List<CustomFilterUrlDto>.from(dash.customFilterUrls);
    _customDomains = List<CustomDomainRuleDto>.from(dash.customDomains);
    _allowlistDomains = List<String>.from(dash.allowlist);
    if (!isAndroid) {
      _recentLogs = List<RecentDnsQueryDto>.from(dash.recentLogs);
    }
  }

  void _applyExportDto(ConfigSyncExportDto exported) {
    if (exported.syncCode.isNotEmpty) {
      _syncCodePs1 = exported.syncCode;
      _syncCodeController.text = exported.syncCode;
    }
    _qrMatrixWidth = exported.qrMatrixWidth;
    _qrMatrixModules = exported.qrMatrixModules;
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _detachVpnMetricsStream();
    _qrFramesSub?.cancel();
    _qrFramesSub = null;
    _customFilterInputController.dispose();
    _pcCustomRuleController.dispose();
    _dnsLookupController.dispose();
    _syncCodeController.dispose();
    _pasteSyncCodeController.dispose();
    _deviceNameController.dispose();
    _adminEmailController.dispose();
    _adminPasswordController.dispose();
    _adminPasswordConfirmController.dispose();
    _unlockPasswordController.dispose();
    _elevEmailController.dispose();
    _elevPasswordController.dispose();
    _elevCode2faController.dispose();
    _elevApprovalJsonController.dispose();
    _elevRequestJsonController.dispose();
    _allowlistInputController.dispose();
    super.dispose();
  }

  bool get _isDark => _theme == ThemeModePreference.dark;
  bool get _isUserRole => _deviceRole == 'user';
  bool get _isPairedUser =>
      _isUserRole &&
      _lastSyncPeerName != null &&
      _lastSyncPeerName!.trim().isNotEmpty;
  bool get _isAndroid => !kIsWeb && defaultTargetPlatform == TargetPlatform.android;
  bool get _isIOS => !kIsWeb && defaultTargetPlatform == TargetPlatform.iOS;

  String _formatTimeHHMMSS(int unixSecs) {
    final dt = DateTime.fromMillisecondsSinceEpoch(unixSecs * 1000).toLocal();
    final hh = dt.hour.toString().padLeft(2, '0');
    final mm = dt.minute.toString().padLeft(2, '0');
    final ss = dt.second.toString().padLeft(2, '0');
    return '$hh:$mm:$ss';
  }


  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      navigatorKey: _navigatorKey,
      title: 'AdSinkDNS',
      debugShowCheckedModeBanner: false,
      theme: ThemeData(
        brightness: _isDark ? Brightness.dark : Brightness.light,
        scaffoldBackgroundColor: _bgApp,
        fontFamily: 'Segoe UI',
        useMaterial3: true,
        textButtonTheme: TextButtonThemeData(
          style: ButtonStyle(
            mouseCursor:
                WidgetStateProperty.all(WidgetStateMouseCursor.clickable),
          ),
        ),
        filledButtonTheme: FilledButtonThemeData(
          style: ButtonStyle(
            mouseCursor:
                WidgetStateProperty.all(WidgetStateMouseCursor.clickable),
          ),
        ),
        elevatedButtonTheme: ElevatedButtonThemeData(
          style: ButtonStyle(
            mouseCursor:
                WidgetStateProperty.all(WidgetStateMouseCursor.clickable),
          ),
        ),
        iconButtonTheme: IconButtonThemeData(
          style: ButtonStyle(
            mouseCursor:
                WidgetStateProperty.all(WidgetStateMouseCursor.clickable),
          ),
        ),
      ),
      home: LayoutBuilder(
        builder: (BuildContext context, BoxConstraints constraints) {
          final isDesktop = constraints.maxWidth >= 720;
          return Scaffold(
            backgroundColor: isDesktop ? _bgDesktopFrame : _bgApp,
            body: SafeArea(
              child: (kReleaseMode && widget.engine == null) ||
                      (widget.engine != null && !_engineStateLoaded)
                  ? const Center(
                      child: Padding(
                        padding: EdgeInsets.all(24),
                        child: Column(
                          mainAxisSize: MainAxisSize.min,
                          children: <Widget>[
                            CircularProgressIndicator(),
                            SizedBox(height: 16),
                            Text(
                              'Initializing secure DNS engine...',
                              textAlign: TextAlign.center,
                            ),
                          ],
                        ),
                      ),
                    )
                  : !_onboardingCompleted
                      ? _buildOnboardingWizard(isDesktop)
                      : (_deviceRole == 'admin' && _isAdminLocked)
                          ? _buildAdminLockScreen(isDesktop)
                          : (isDesktop
                              ? _buildDesktopLayout(context)
                              : _buildMobileLayout(context)),
            ),
          );
        },
      ),
    );
  }

}
