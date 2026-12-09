import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'src/rust/api/dto.dart';
import 'src/rust/api/engine.dart';
import 'src/rust/frb_generated.dart';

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

class _AdSinkDnsAppState extends State<AdSinkDnsApp>
    with WidgetsBindingObserver {
  static const MethodChannel _vpnChannel =
      MethodChannel('com.adsinkdns.app/vpn');
  static const EventChannel _vpnMetricsChannel =
      EventChannel('com.adsinkdns.app/vpn_metrics');
  static const MethodChannel _qrCameraChannel =
      MethodChannel('com.adsinkdns.app/qr_camera');
  static const EventChannel _qrCameraFramesChannel =
      EventChannel('com.adsinkdns.app/qr_camera/frames');
  static const MethodChannel _trayChannel =
      MethodChannel('com.adsinkdns.app/tray');
  static const MethodChannel _startupChannel =
      MethodChannel('com.adsinkdns.app/startup');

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

  String _appVersion = '0.2.2';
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
  String _pendingElevEphemeralSk = '';
  String _pendingElevRequestJson = '';

  int _sampleBlockedIdx = 0;
  static const List<String> _sampleBlockedDomains = <String>[
    'pagead2.googlesyndication.com',
    'ads-api.twitter.com',
    'vortex.data.microsoft.com',
    'graph.facebook.com',
    'telemetry.mozilla.org',
  ];

  static const Map<int, int> _catalogEstimatedRules = <int, int>{
    1: 420,
    2: 43500,
    3: 76100,
    4: 190000,
    5: 18500,
  };

  static const Map<int, String> _catalogDescriptions = <int, String>{
    1: 'Built-in offline engine · Zero Wi-Fi required',
    2: '43.5K rules · Blocks tracking scripts & telemetry',
    3: '76.1K rules · Unified hosts (ads & malware)',
    4: '190.0K rules · Comprehensive mobile & desktop ad block',
    5: '18.5K rules · Phishing & malicious domain guard',
  };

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
        name: 'AdSinkDNS Core Ads & Trackers',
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
        name: 'StevenBlack Unified',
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
        name: 'Security & Anti-Phishing Shield',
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

  Future<void> _checkWindowsSystemDnsState() async {
    if (kIsWeb || defaultTargetPlatform != TargetPlatform.windows) return;
    try {
      final res = await Process.run(
        'ipconfig.exe',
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
    final scriptPath =
        '${Directory.systemTemp.path}${Platform.pathSeparator}adsinkdns_set_dns.ps1';
    final scriptBody = targetEnable
        ? r'''
$adapters = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' }
foreach ($a in $adapters) {
    Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses @('127.0.0.1','::1','1.1.1.1') -ErrorAction SilentlyContinue
    netsh interface ipv4 set dnsservers name="$($a.Name)" static 127.0.0.1 primary validate=no | Out-Null
    netsh interface ipv4 add dnsservers name="$($a.Name)" 1.1.1.1 index=2 validate=no | Out-Null
    netsh interface ipv6 set dnsservers name="$($a.Name)" static ::1 primary validate=no | Out-Null
}
Clear-DnsClientCache -ErrorAction SilentlyContinue
ipconfig /flushdns | Out-Null
'''
        : r'''
$adapters = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' }
foreach ($a in $adapters) {
    Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ResetServerAddresses -ErrorAction SilentlyContinue
    netsh interface ipv4 set dnsservers name="$($a.Name)" dhcp | Out-Null
    netsh interface ipv6 set dnsservers name="$($a.Name)" dhcp | Out-Null
}
Clear-DnsClientCache -ErrorAction SilentlyContinue
ipconfig /flushdns | Out-Null
''';

    try {
      await File(scriptPath).writeAsString(scriptBody);
      await Process.run(
        'powershell.exe',
        <String>[
          '-NoProfile',
          '-ExecutionPolicy',
          'Bypass',
          '-Command',
          'Start-Process powershell.exe -Verb RunAs -WindowStyle Hidden -Wait -ArgumentList \'-NoProfile -ExecutionPolicy Bypass -File "$scriptPath"\'',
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
        final exported = await eng.configSyncExport();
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

  void _recordSyncActivityAt(int unixSecs, String text) {
    final entry = '${_formatTimeHHMMSS(unixSecs)} - $text';
    if (_syncActivityLog.isNotEmpty && _syncActivityLog.first == entry) return;
    _syncActivityLog.insert(0, entry);
    if (_syncActivityLog.length > 3) {
      _syncActivityLog.removeRange(3, _syncActivityLog.length);
    }
  }

  void _recordSyncActivity(String text) {
    final nowSecs = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    _recordSyncActivityAt(nowSecs, text);
  }

  Future<void> _setDeviceRole(String role) async {
    final normalized = role.toLowerCase() == 'user' ? 'user' : 'admin';
    if (normalized == 'admin' && _isUserRole) {
      await _openAdmin2faElevationDialog();
      return;
    }
    if (_isAdminLocked && normalized == 'user') {
      _showStatusBanner('Unlock Admin before changing device role.', isError: true);
      return;
    }
    setState(() {
      _deviceRole = normalized;
      if (normalized == 'user') {
        _lanPeers = const <LanPeerDto>[];
      }
    });
    final eng = widget.engine;
    if (eng != null) {
      try {
        final dash = await eng.setDeviceRole(role: normalized);
        if (!mounted) return;
        setState(() => _applyDashboardDto(dash));
      } catch (e) {
        if (!mounted) return;
        _showStatusBanner('Role change failed: $e', isError: true);
      }
    }
  }

  Future<void> _openAdmin2faElevationDialog() async {
    final ctx = _navigatorKey.currentContext;
    if (ctx == null) return;
    await showDialog<void>(
      context: ctx,
      builder: (BuildContext dialogCtx) {
        return AlertDialog(
          key: const Key('admin_2fa_elevation_dialog'),
          backgroundColor: _bgCard,
          title: Text(
            'Admin 2FA Verification Required',
            style: TextStyle(color: _textMain, fontSize: 16, fontWeight: FontWeight.w700),
          ),
          content: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: <Widget>[
                Text(
                  'A User device cannot become Admin without Email + Password + encrypted 2FA approval from a current Admin.',
                  style: TextStyle(color: _textSub, fontSize: 12),
                ),
                const SizedBox(height: 10),
                TextField(
                  key: const Key('elev_email_input'),
                  controller: _elevEmailController,
                  style: TextStyle(color: _textMain, fontSize: 12.5),
                  decoration: InputDecoration(
                    labelText: 'Admin Email',
                    labelStyle: TextStyle(color: _textSub, fontSize: 12),
                  ),
                ),
                const SizedBox(height: 8),
                TextField(
                  key: const Key('elev_password_input'),
                  controller: _elevPasswordController,
                  obscureText: true,
                  style: TextStyle(color: _textMain, fontSize: 12.5),
                  decoration: InputDecoration(
                    labelText: 'Admin Password',
                    labelStyle: TextStyle(color: _textSub, fontSize: 12),
                  ),
                ),
                const SizedBox(height: 8),
                TextField(
                  key: const Key('elev_approval_input'),
                  controller: _elevApprovalJsonController,
                  style: TextStyle(color: _textMain, fontSize: 11.5),
                  decoration: InputDecoration(
                    labelText: 'Encrypted 2FA Approval Payload',
                    labelStyle: TextStyle(color: _textSub, fontSize: 12),
                  ),
                ),
                const SizedBox(height: 8),
                TextField(
                  key: const Key('elev_code_2fa_input'),
                  controller: _elevCode2faController,
                  style: TextStyle(color: _textMain, fontSize: 12.5),
                  decoration: InputDecoration(
                    labelText: '6-digit 2FA Code',
                    labelStyle: TextStyle(color: _textSub, fontSize: 12),
                  ),
                ),
                if (_pendingElevRequestJson.isNotEmpty) ...<Widget>[
                  const SizedBox(height: 8),
                  SelectableText(
                    'Request: $_pendingElevRequestJson',
                    style: const TextStyle(color: _greenMain, fontSize: 10.5),
                  ),
                ],
              ],
            ),
          ),
          actions: <Widget>[
            TextButton(
              onPressed: () => Navigator.of(dialogCtx).pop(),
              child: const Text('Cancel'),
            ),
            TextButton(
              onPressed: () async {
                final eng = widget.engine;
                if (eng == null) return;
                try {
                  final raw = await eng.createAdminElevationRequest(
                    email: _elevEmailController.text.trim(),
                    password: _elevPasswordController.text,
                  );
                  if (!mounted) return;
                  final decoded = jsonDecode(raw) as Map<String, dynamic>;
                  setState(() {
                    _pendingElevRequestJson = jsonEncode(decoded['request']);
                    _pendingElevEphemeralSk =
                        (decoded['ephemeral_sk'] ?? '').toString();
                  });
                } catch (e) {
                  if (mounted) {
                    _showStatusBanner('2FA request failed: $e', isError: true);
                  }
                }
              },
              child: const Text('Generate Request'),
            ),
            ElevatedButton(
              onPressed: () async {
                final eng = widget.engine;
                if (eng == null) {
                  Navigator.of(dialogCtx).pop();
                  return;
                }
                try {
                  final dash = await eng.completeAdminElevation2fa(
                    approvalJson: _elevApprovalJsonController.text.trim(),
                    ephemeralSkHex: _pendingElevEphemeralSk,
                    email: _elevEmailController.text.trim(),
                    password: _elevPasswordController.text,
                    code2fa: _elevCode2faController.text.trim(),
                  );
                  if (!mounted) return;
                  setState(() => _applyDashboardDto(dash));
                  if (dialogCtx.mounted) Navigator.of(dialogCtx).pop();
                  _showStatusBanner('Device elevated to Admin via 2FA');
                } catch (e) {
                  if (mounted) {
                    _showStatusBanner('2FA verification failed: $e', isError: true);
                  }
                }
              },
              child: const Text('Verify 2FA'),
            ),
          ],
        );
      },
    );
  }

  Future<void> _saveDeviceName(String rawName) async {
    final trimmed = rawName.trim();
    if (trimmed.isEmpty) return;
    setState(() => _deviceName = trimmed);
    final eng = widget.engine;
    if (eng != null) {
      try {
        final dash = await eng.setDeviceName(name: trimmed);
        if (!mounted) return;
        setState(() => _applyDashboardDto(dash));
      } catch (_) {}
    }
    if (mounted) {
      _showStatusBanner('Device name saved: $trimmed');
    }
  }

  Future<void> _completeOnboarding() async {
    final pendingName = _deviceNameController.text.trim();
    if (pendingName.isNotEmpty && pendingName != _deviceName) {
      await _saveDeviceName(pendingName);
    }
    if (!mounted) return;
    setState(() {
      _onboardingCompleted = true;
      _onboardingStep = 0;
    });
    final eng = widget.engine;
    if (eng != null) {
      try {
        final dash = await eng.setOnboardingCompleted(completed: true);
        if (!mounted) return;
        setState(() => _applyDashboardDto(dash));
      } catch (_) {}
    }
  }

  Future<void> _openExternalUrl(String url) async {
    try {
      if (_isAndroid) {
        await _vpnChannel.invokeMethod<void>(
          'openExternalUrl',
          <String, Object?>{'url': url},
        );
      } else if (Platform.isWindows) {
        await _trayChannel.invokeMethod<void>(
          'openExternalUrl',
          <String, Object?>{'url': url},
        );
      }
    } catch (_) {
      _showStatusBanner('Open in browser: $url');
    }
  }

  Color get _bgApp =>
      _isDark ? const Color(0xFF0C0E11) : const Color(0xFFF3F5F8);
  Color get _bgDesktopFrame =>
      _isDark ? const Color(0xFF0D0F12) : const Color(0xFFF8FAFC);
  Color get _bgSidebar =>
      _isDark ? const Color(0xFF0B0D10) : const Color(0xFFEEF2F6);
  Color get _bgCard =>
      _isDark ? const Color(0xFF181B20) : const Color(0xFFFFFFFF);
  Color get _bgDesktopPanel =>
      _isDark ? const Color(0xFF14171C) : const Color(0xFFFFFFFF);
  Color get _bgInput =>
      _isDark ? const Color(0xFF0C0E12) : const Color(0xFFF1F5F9);
  Color get _borderSubtle =>
      _isDark ? const Color(0xFF222730) : const Color(0xFFD0D7DE);
  Color get _textMain =>
      _isDark ? const Color(0xFFF3F4F6) : const Color(0xFF0F172A);
  Color get _textSub =>
      _isDark ? const Color(0xFF8B949E) : const Color(0xFF475569);

  static const Color _greenMain = Color(0xFF28C752);
  static const Color _greenPill = Color(0xFF1F6B34);
  static const Color _redBlock = Color(0xFFF25F5C);
  static const Color _blueStat = Color(0xFF388BFD);
  static const Color _purpleStat = Color(0xFFA371F7);
  static const Color _amberStat = Color(0xFFE3B341);

  int get _activeListsCount {
    final catCount = _filterCatalog.where((e) => e.enabled).length;
    final customCount = _customFilterUrls.where((e) => e.enabled).length;
    return catCount + customCount;
  }

  String get _formattedActiveRulesCount {
    int total = 0;
    for (final entry in _filterCatalog) {
      if (entry.enabled) {
        final count = entry.rulesCount > 50
            ? entry.rulesCount
            : (_catalogEstimatedRules[entry.id] ?? entry.rulesCount);
        total += count;
      }
    }
    for (final custom in _customFilterUrls) {
      if (custom.enabled) {
        total += custom.rulesCount > 0 ? custom.rulesCount : 8400;
      }
    }
    total += _customDomains.where((d) => d.enabled).length;
    if (total >= 1000) {
      return '${(total / 1000.0).toStringAsFixed(1)}K';
    }
    return total.toString();
  }

  String get _blockRateText {
    if (_totalQueries <= 0) return '0.0%';
    final pct = (_blockedQueries / _totalQueries) * 100.0;
    return '${pct.toStringAsFixed(1)}%';
  }

  String get _uptimeText {
    final mins = (_uptimeSecs ~/ 60).clamp(1, 9999);
    final secs = _uptimeSecs % 60;
    return '${mins}m ${secs}s';
  }

  List<RecentDnsQueryDto> get _filteredLogs {
    switch (_logFilter) {
      case LogFilterMode.all:
        return _recentLogs;
      case LogFilterMode.blocked:
        return _recentLogs.where((l) => l.blocked).toList();
      case LogFilterMode.allowed:
        return _recentLogs.where((l) => !l.blocked).toList();
    }
  }

  void _showStatusBanner(String message, {bool isError = false}) {
    setState(() {
      _statusBannerMessage = message;
      _statusBannerIsError = isError;
    });
  }

  Future<void> _toggleShield() async {
    final nextState = !_shieldActive;
    setState(() {
      _shieldActive = nextState;
    });

    if (!kIsWeb && defaultTargetPlatform == TargetPlatform.android) {
      try {
        if (nextState) {
          final granted = await _vpnChannel.invokeMethod<bool>(
                'startVpn',
                <String, Object?>{'dnsPort': 15353},
              ) ??
              false;
          if (!granted && mounted) {
            setState(() {
              _shieldActive = false;
            });
            _showStatusBanner(
              'VPN permission was not granted',
              isError: true,
            );
            return;
          }
        } else {
          await _vpnChannel.invokeMethod<bool>('stopVpn');
        }
      } catch (_) {}
    }

    final eng = widget.engine;
    if (eng != null) {
      try {
        if (nextState) {
          await eng.startProtection();
        } else {
          await eng.stopProtection();
        }
        final dash = await eng.getDashboardState();
        if (!mounted) return;
        setState(() {
          _applyDashboardDto(dash);
          _shieldActive = nextState;
        });
      } catch (_) {}
    }
  }

  Future<void> _simulateDnsBlock({String? customDomain}) async {
    if (!_shieldActive) return;
    final domain = (customDomain != null && customDomain.trim().isNotEmpty)
        ? customDomain.trim().toLowerCase()
        : _sampleBlockedDomains[
            _sampleBlockedIdx++ % _sampleBlockedDomains.length];

    final eng = widget.engine;
    if (eng != null) {
      try {
        final res = await eng.dnsLookupTest(domain: domain);
        final dash = await eng.getDashboardState();
        if (!mounted) return;
        setState(() {
          _applyDashboardDto(dash);
        });
        _showStatusBanner(
          res.blocked
              ? 'Blocked ${res.domain} -> ${res.resolvedIp} (${res.ruleTag})'
              : 'Allowed ${res.domain} -> ${res.resolvedIp}',
        );
        return;
      } catch (_) {}
    }

    final now = DateTime.now();
    final hms =
        '${now.hour.toString().padLeft(2, '0')}:${now.minute.toString().padLeft(2, '0')}:${now.second.toString().padLeft(2, '0')}';

    final matchedCatalog = _filterCatalog.where((c) => c.enabled).toList();
    final tag = matchedCatalog.isNotEmpty
        ? 'REF #${matchedCatalog.first.id} · ${matchedCatalog.first.name}'
        : 'Custom Rule';

    setState(() {
      _totalQueries += 1;
      _blockedQueries += 1;
      _recentLogs.insert(
        0,
        RecentDnsQueryDto(
          timestampMs: now.millisecondsSinceEpoch,
          timestampHms: hms,
          qtype: 'A',
          domain: domain,
          latencyMs: 1,
          blocked: true,
          ruleTag: tag,
          resolvedIp: '0.0.0.0',
        ),
      );
      if (_recentLogs.length > 50) {
        _recentLogs.removeRange(50, _recentLogs.length);
      }
    });
  }

  Future<void> _toggleCatalogFilter(int id, bool enabled) async {
    setState(() {
      _filterCatalog = _filterCatalog
          .map(
            (e) => e.id == id
                ? FilterCatalogEntryDto(
                    id: e.id,
                    name: e.name,
                    url: e.url,
                    rulesCount: e.rulesCount,
                    enabled: enabled,
                  )
                : e,
          )
          .toList();
      _rebuildLocalSyncCode();
    });

    final eng = widget.engine;
    if (eng != null) {
      try {
        final dash = await eng.toggleFilterList(id: id, enabled: enabled);
        final exported = await eng.configSyncExport();
        if (!mounted) return;
        setState(() {
          _applyDashboardDto(dash);
          _applyExportDto(exported);
        });
      } catch (_) {}
    }
  }

  Future<void> _addCustomFilterOrRule(String rawInput) async {
    final trimmed = rawInput.trim();
    if (trimmed.isEmpty) return;

    if (trimmed.contains('://') &&
        !trimmed.toLowerCase().startsWith('https://')) {
      _showStatusBanner(
        'Anti-Quishing Guard: Custom filter list URLs must use https://',
        isError: true,
      );
      return;
    }

    final eng = widget.engine;
    if (eng != null) {
      try {
        final dash = await eng.addCustomFilterOrRule(input: trimmed);
        final exported = await eng.configSyncExport();
        if (!mounted) return;
        setState(() {
          _applyDashboardDto(dash);
          _applyExportDto(exported);
          _customFilterInputController.clear();
        });
        _showStatusBanner('Added filter entry: $trimmed');
        return;
      } catch (e) {
        _showStatusBanner(e.toString(), isError: true);
        return;
      }
    }

    setState(() {
      if (trimmed.toLowerCase().startsWith('https://')) {
        final exists = _customFilterUrls.any((u) => u.url == trimmed);
        if (!exists) {
          _customFilterUrls.add(
            CustomFilterUrlDto(
              url: trimmed,
              enabled: true,
              rulesCount: 8400,
            ),
          );
        }
      } else {
        final cleanDom = trimmed.toLowerCase();
        final exists = _customDomains.any((d) => d.domain == cleanDom);
        if (!exists) {
          _customDomains.add(
            CustomDomainRuleDto(domain: cleanDom, enabled: true),
          );
        }
      }
      _customFilterInputController.clear();
      _rebuildLocalSyncCode();
    });
    _showStatusBanner('Added filter entry: $trimmed');
  }

  Future<void> _toggleCustomUrl(String url, bool enabled) async {
    setState(() {
      _customFilterUrls = _customFilterUrls
          .map(
            (u) => u.url == url
                ? CustomFilterUrlDto(
                    url: u.url,
                    enabled: enabled,
                    rulesCount: u.rulesCount,
                  )
                : u,
          )
          .toList();
      _rebuildLocalSyncCode();
    });

    final eng = widget.engine;
    if (eng != null) {
      try {
        final dash =
            await eng.toggleCustomFilterOrRule(target: url, enabled: enabled);
        final exported = await eng.configSyncExport();
        if (!mounted) return;
        setState(() {
          _applyDashboardDto(dash);
          _applyExportDto(exported);
        });
      } catch (_) {}
    }
  }

  Future<void> _toggleCustomDomain(String domain, bool enabled) async {
    setState(() {
      _customDomains = _customDomains
          .map(
            (d) => d.domain == domain
                ? CustomDomainRuleDto(domain: d.domain, enabled: enabled)
                : d,
          )
          .toList();
      _rebuildLocalSyncCode();
    });

    final eng = widget.engine;
    if (eng != null) {
      try {
        final dash = await eng.toggleCustomFilterOrRule(
          target: domain,
          enabled: enabled,
        );
        final exported = await eng.configSyncExport();
        if (!mounted) return;
        setState(() {
          _applyDashboardDto(dash);
          _applyExportDto(exported);
        });
      } catch (_) {}
    }
  }

  Future<void> _toggleLanSync() async {
    if (_isPairedUser && _lanSyncEnabled) {
      _showStatusBanner(
        'Wi-Fi Sync is locked ON while synced with $_lastSyncPeerName.',
        isError: true,
      );
      return;
    }
    final next = !_lanSyncEnabled;
    setState(() {
      _lanSyncEnabled = next;
      _rebuildLocalSyncCode();
    });

    final eng = widget.engine;
    if (eng != null) {
      try {
        final dash = await eng.setLanSyncEnabled(enabled: next);
        final exported = await eng.configSyncExport(
          includeSettings: _syncIncludeSettings,
        );
        if (!mounted) return;
        setState(() {
          _applyDashboardDto(dash);
          _applyExportDto(exported);
        });
        if (next) {
          _startLanPeerEventLoop();
          await _refreshLanPeers();
          Future<void>.delayed(const Duration(milliseconds: 1500), () {
            if (mounted && _lanSyncEnabled) {
              unawaited(_refreshLanPeers());
            }
          });
        } else if (mounted) {
          setState(() => _lanPeers = const <LanPeerDto>[]);
        }
      } catch (e) {
        if (mounted) {
          setState(() => _lanSyncEnabled = !next);
          _showStatusBanner(e.toString(), isError: true);
        }
      }
    }
  }

  Future<void> _manualScanLanPeers() async {
    final eng = widget.engine;
    if (eng == null || !_lanSyncEnabled) return;
    try {
      final peers = await eng.clearRevokedLanPeers();
      if (!mounted) return;
      setState(() {
        _lanPeers = peers;
      });
    } catch (_) {
      await _refreshLanPeers();
    }
  }

  Future<void> _refreshLanPeers() async {
    final eng = widget.engine;
    if (eng == null || !_lanSyncEnabled) return;
    try {
      final peers = await eng.listLanPeers();
      if (!mounted) return;
      setState(() {
        _lanPeers = peers;
      });
      if (_autoSyncEnabled && _needsSync && peers.isNotEmpty) {
        await _triggerAutoSyncIfNeeded();
      }
    } catch (_) {}
  }

  Future<void> _triggerAutoSyncIfNeeded() async {
    final eng = widget.engine;
    if (eng == null ||
        !_autoSyncEnabled ||
        !_lanSyncEnabled ||
        _isUserRole ||
        _isAutoSyncing) {
      return;
    }
    _isAutoSyncing = true;
    try {
      final res = await eng.syncIfNeeded();
      if (res != null && mounted) {
        final dash = await eng.getDashboardState();
        if (!mounted) return;
        setState(() {
          _peerLastSyncAtUnix[res.peerName] = res.syncedAtUnix;
          _applyDashboardDto(dash);
          _recordSyncActivityAt(
            res.syncedAtUnix,
            'Auto-synced to ${res.peerName} (ACK OK)',
          );
        });
        _showStatusBanner(res.message);
      }
    } catch (_) {
    } finally {
      _isAutoSyncing = false;
    }
  }

  Future<void> _confirmResetApp() async {
    final dialogContext = _navigatorKey.currentContext ?? context;
    final confirmed = await showDialog<bool>(
      context: dialogContext,
      builder: (BuildContext ctx) => AlertDialog(
        title: const Text('Reset App'),
        content: const Text(
          'This will clear local settings, admin credentials, and paired sync devices, then return to First Setup. Sync with previously linked devices will stop working until re-paired.',
        ),
        actions: <Widget>[
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(false),
            child: const Text('Cancel'),
          ),
          FilledButton(
            key: const Key('confirm_reset_app_btn'),
            onPressed: () => Navigator.of(ctx).pop(true),
            child: const Text('Confirm'),
          ),
        ],
      ),
    );
    if (confirmed != true || !mounted) return;
    final eng = widget.engine;
    if (eng != null) {
      try {
        final dash = await eng.resetAppState();
        if (!mounted) return;
        setState(() {
          _applyDashboardDto(dash);
          _lanPeers = <LanPeerDto>[];
          _peerLastSyncAtUnix.clear();
          _syncActivityLog.clear();
          _deviceNameController.clear();
          _pasteSyncCodeController.clear();
          _onboardingStep = 0;
          _onboardingCompleted = false;
        });
        _showStatusBanner('App reset complete.');
        return;
      } catch (e) {
        if (mounted) {
          _showStatusBanner(e.toString(), isError: true);
        }
        return;
      }
    }
    setState(() {
      _lanPeers = <LanPeerDto>[];
      _lastSyncPeerName = null;
      _lastSyncAtUnix = null;
      _deviceNameController.clear();
      _onboardingStep = 0;
      _onboardingCompleted = false;
    });
  }

  Future<void> _confirmRemoveLanPeer(LanPeerDto peer) async {
    final dialogContext = _navigatorKey.currentContext ?? context;
    final confirmed = await showDialog<bool>(
      context: dialogContext,
      builder: (BuildContext ctx) => AlertDialog(
        title: const Text('Remove Device'),
        content: Text(
          'Remove "${peer.devName}" (${peer.ip}) from synced devices? You will need to re-pair to sync with it again.',
        ),
        actions: <Widget>[
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(false),
            child: const Text('Cancel'),
          ),
          FilledButton(
            key: const Key('confirm_remove_peer_btn'),
            onPressed: () => Navigator.of(ctx).pop(true),
            child: const Text('Confirm'),
          ),
        ],
      ),
    );
    if (confirmed != true || !mounted) return;
    final eng = widget.engine;
    if (eng != null) {
      try {
        final peers = await eng.revokeLanPeer(peerDevId: peer.devId);
        if (!mounted) return;
        setState(() {
          _lanPeers = peers;
          _peerLastSyncAtUnix.remove(peer.devId);
          _peerLastSyncAtUnix.remove(peer.devName);
        });
        _showStatusBanner('Removed ${peer.devName}.');
        return;
      } catch (e) {
        if (mounted) {
          _showStatusBanner(e.toString(), isError: true);
        }
        return;
      }
    }
    setState(() {
      _lanPeers = _lanPeers.where((p) => p.devId != peer.devId).toList();
    });
  }

  Future<void> _sendToActiveLanPeer([LanPeerDto? specificPeer]) async {
    if (!_lanSyncEnabled) {
      _showStatusBanner('Enable Local Wi-Fi Sync first.');
      return;
    }
    final eng = widget.engine;
    if (eng == null) {
      _showStatusBanner('Engine is not initialized.');
      return;
    }
    await _refreshLanPeers();
    final target = specificPeer ?? (_lanPeers.isNotEmpty ? _lanPeers.first : null);
    if (target == null) {
      _showStatusBanner(
        'No AdSinkDNS device detected on this Wi-Fi network. Enable Local Wi-Fi Sync on the other device and tap Scan Wi-Fi.',
      );
      return;
    }
    setState(() => _isSendingLanSync = true);
    try {
      final res = await eng.sendConfigToLanPeer(
        peerIp: target.ip,
        peerPort: target.port,
        peerName: target.devName,
        peerId: target.devId,
      );
      final dash = await eng.getDashboardState();
      if (!mounted) return;
      setState(() {
        _peerLastSyncAtUnix[target.devId] = res.syncedAtUnix;
        _peerLastSyncAtUnix[res.peerName] = res.syncedAtUnix;
        _applyDashboardDto(dash);
        _recordSyncActivityAt(
          res.syncedAtUnix,
          'Pushed to ${res.peerName} (ACK OK)',
        );
      });
      _showStatusBanner(res.message);
    } catch (e) {
      if (!mounted) return;
      setState(() => _recordSyncActivity('Sync failed: ${target.devName}'));
      _showStatusBanner('Sync failed: $e');
    } finally {
      if (mounted) {
        setState(() => _isSendingLanSync = false);
      }
    }
  }

  Future<void> _toggleAutoSync() async {
    final next = !_autoSyncEnabled;
    setState(() => _autoSyncEnabled = next);
    final eng = widget.engine;
    if (eng != null) {
      try {
        final dash = await eng.setAutoSyncEnabled(enabled: next);
        if (!mounted) return;
        setState(() => _applyDashboardDto(dash));
        if (next) {
          await _triggerAutoSyncIfNeeded();
        }
      } catch (_) {}
    }
  }

  Future<void> _toggleOpenInBackground() async {
    final next = !_openInBackground;
    setState(() => _openInBackground = next);
    if (Platform.isWindows || Platform.isMacOS) {
      try {
        await _trayChannel.invokeMethod<void>(
          'setOpenInBackground',
          <String, Object?>{'enabled': next},
        );
      } catch (_) {}
    }
    final eng = widget.engine;
    if (eng != null) {
      try {
        final dash = await eng.setOpenInBackground(enabled: next);
        if (!mounted) return;
        setState(() => _applyDashboardDto(dash));
      } catch (_) {}
    }
  }

  Future<void> _toggleLaunchAtStartup() async {
    final next = !_launchAtStartup;
    setState(() => _launchAtStartup = next);
    if (!kIsWeb) {
      try {
        if (defaultTargetPlatform == TargetPlatform.windows) {
          await _trayChannel.invokeMethod<bool>(
            'setLaunchAtStartup',
            <String, Object?>{'enabled': next},
          );
        } else if (defaultTargetPlatform == TargetPlatform.android) {
          await _vpnChannel.invokeMethod<bool>(
            'setLaunchAtStartup',
            <String, Object?>{'enabled': next},
          );
        } else if (defaultTargetPlatform == TargetPlatform.macOS) {
          await _startupChannel.invokeMethod<bool>(
            'setLaunchAtStartup',
            <String, Object?>{'enabled': next},
          );
        }
      } catch (_) {}
    }
    final eng = widget.engine;
    if (eng != null) {
      try {
        final dash = await eng.setLaunchAtStartup(enabled: next);
        if (!mounted) return;
        setState(() => _applyDashboardDto(dash));
      } catch (_) {}
    }
  }

  Future<void> _toggleAndroidNotifications() async {
    final next = !_androidNotificationsEnabled;
    if (next && _isAndroid) {
      try {
        final granted = await _vpnChannel.invokeMethod<bool>(
          'requestNotificationPermission',
        );
        if (granted == false) {
          _showStatusBanner('Notification permission denied by Android.');
          return;
        }
      } catch (_) {}
    }
    setState(() => _androidNotificationsEnabled = next);
    if (_isAndroid) {
      try {
        await _vpnChannel.invokeMethod<void>(
          'setNotificationsEnabled',
          <String, Object?>{'enabled': next},
        );
      } catch (_) {}
    }
    final eng = widget.engine;
    if (eng != null) {
      try {
        final dash = await eng.setAndroidNotificationsEnabled(enabled: next);
        if (!mounted) return;
        setState(() => _applyDashboardDto(dash));
      } catch (_) {}
    }
  }

  String _formatLastSyncDate(int? unixSecs) {
    if (unixSecs == null || unixSecs <= 0) return 'Never';
    final dt = DateTime.fromMillisecondsSinceEpoch(unixSecs * 1000).toLocal();
    String two(int v) => v.toString().padLeft(2, '0');
    return '${dt.year}-${two(dt.month)}-${two(dt.day)} ${two(dt.hour)}:${two(dt.minute)}';
  }

  Widget _buildSyncStatusMetadataCard() {
    final peerLabel = _isUserRole
        ? ((_lastSyncPeerName != null && _lastSyncPeerName!.isNotEmpty)
            ? '$_lastSyncPeerName (Admin)'
            : 'Waiting for Admin')
        : ((_lastSyncPeerName != null && _lastSyncPeerName!.isNotEmpty)
            ? _lastSyncPeerName!
            : 'None');

    final liveStatusLabel = !_lanSyncEnabled
        ? 'Wi-Fi Sync Off'
        : _isSendingLanSync
            ? 'Syncing...'
            : _isUserRole
                ? ((_lastSyncPeerName != null && _lastSyncPeerName!.isNotEmpty)
                    ? 'Synced with Admin'
                    : 'Waiting for Admin')
                : 'Listening on Wi-Fi';

    return Container(
      margin: const EdgeInsets.only(bottom: 10),
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: _bgCard,
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: _borderSubtle),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Wrap(
            alignment: WrapAlignment.spaceBetween,
            crossAxisAlignment: WrapCrossAlignment.center,
            spacing: 8,
            runSpacing: 6,
            children: <Widget>[
              Text(
                'Sync Status',
                style: TextStyle(
                  fontSize: 13.5,
                  fontWeight: FontWeight.w700,
                  color: _textMain,
                ),
              ),
              Container(
                padding: const EdgeInsets.symmetric(
                  horizontal: 8,
                  vertical: 2,
                ),
                decoration: BoxDecoration(
                  color: _isUserRole
                      ? _borderSubtle
                      : _greenMain.withValues(alpha: 0.16),
                  borderRadius: BorderRadius.circular(6),
                ),
                child: Text(
                  _isUserRole ? 'User' : 'Admin',
                  style: TextStyle(
                    fontSize: 11,
                    fontWeight: FontWeight.w600,
                    color: _isUserRole ? _textSub : _greenMain,
                  ),
                ),
              ),
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                decoration: BoxDecoration(
                  color: _lanSyncEnabled
                      ? _greenMain.withValues(alpha: 0.14)
                      : _bgInput,
                  borderRadius: BorderRadius.circular(12),
                ),
                child: Text(
                  liveStatusLabel,
                  style: TextStyle(
                    fontSize: 11,
                    fontWeight: FontWeight.w600,
                    color: _lanSyncEnabled ? _greenMain : _textSub,
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 10),
          _buildDiagRow('Last Sync', _formatLastSyncDate(_lastSyncAtUnix), _textMain),
          const SizedBox(height: 6),
          _buildDiagRow(
            _isUserRole ? 'Managed By' : 'Synced Device',
            peerLabel,
            _textMain,
          ),
          if (!_isUserRole) ...<Widget>[
            const SizedBox(height: 6),
            _buildDiagRow(
              'Config State',
              _needsSync ? 'Changes pending sync' : 'Up to date',
              _needsSync ? const Color(0xFFE3B341) : _greenMain,
            ),
          ],
          const Divider(height: 18),
          Row(
            children: <Widget>[
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Text(
                      'Wi-Fi Sync',
                      style: TextStyle(
                        fontSize: 12.5,
                        fontWeight: FontWeight.w600,
                        color: _textMain,
                      ),
                    ),
                    Text(
                      _isPairedUser
                          ? 'Managed by Admin ($_lastSyncPeerName) · Always active'
                          : (_isUserRole
                              ? 'Allow Admin on the same Wi-Fi to push updates'
                              : 'Discover and sync User devices on the same Wi-Fi'),
                      style: TextStyle(fontSize: 11, color: _textSub),
                    ),
                  ],
                ),
              ),
              if (_isPairedUser)
                Container(
                  key: const Key('lan_sync_locked_badge'),
                  padding: const EdgeInsets.symmetric(
                    horizontal: 8,
                    vertical: 4,
                  ),
                  decoration: BoxDecoration(
                    color: _greenMain.withValues(alpha: 0.16),
                    borderRadius: BorderRadius.circular(999),
                    border: Border.all(
                      color: _greenMain.withValues(alpha: 0.45),
                    ),
                  ),
                  child: const Text(
                    'Locked ON',
                    style: TextStyle(
                      fontSize: 10.5,
                      fontWeight: FontWeight.w700,
                      color: _greenMain,
                    ),
                  ),
                )
              else
                _buildPillToggle(
                  key: const Key('lan_sync_toggle'),
                  value: _lanSyncEnabled,
                  onChanged: (_) => _toggleLanSync(),
                ),
            ],
          ),
          if (!_isUserRole) ...<Widget>[
            const SizedBox(height: 8),
            Row(
              children: <Widget>[
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Text(
                        'Auto-Sync (On Change)',
                        style: TextStyle(
                          fontSize: 12.5,
                          fontWeight: FontWeight.w600,
                          color: _textMain,
                        ),
                      ),
                      Text(
                        'Pushes updates only when rules or lists change',
                        style: TextStyle(fontSize: 11, color: _textSub),
                      ),
                    ],
                  ),
                ),
                _buildPillToggle(
                  key: const Key('auto_sync_switch'),
                  value: _autoSyncEnabled,
                  onChanged: (_) => _toggleAutoSync(),
                ),
              ],
            ),
            const SizedBox(height: 8),
            Row(
              children: <Widget>[
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Text(
                        'Include Security & Theme Settings',
                        style: TextStyle(
                          fontSize: 12.5,
                          fontWeight: FontWeight.w600,
                          color: _textMain,
                        ),
                      ),
                      Text(
                        _syncIncludeSettings
                            ? 'Applies to QR Code, Wi-Fi Push & Manual (Theme, Kill-Switch, Screen-Off & SafeSearch)'
                            : 'Applies to QR Code, Wi-Fi Push & Manual (Filter Lists only)',
                        style: TextStyle(fontSize: 11, color: _textSub),
                      ),
                    ],
                  ),
                ),
                _buildPillToggle(
                  key: const Key('sync_include_settings_toggle'),
                  value: _syncIncludeSettings,
                  onChanged: (val) {
                    setState(() {
                      _syncIncludeSettings = val;
                      _rebuildLocalSyncCode();
                    });
                  },
                ),
              ],
            ),
          ],
          if (_syncActivityLog.isNotEmpty) ...<Widget>[
            const Divider(height: 16),
            Text(
              'Live Activity',
              style: TextStyle(
                fontSize: 11,
                fontWeight: FontWeight.w600,
                color: _textSub,
              ),
            ),
            const SizedBox(height: 4),
            for (final item in _syncActivityLog)
              Padding(
                padding: const EdgeInsets.only(bottom: 2),
                child: Text(
                  item,
                  style: const TextStyle(
                    fontSize: 11,
                    fontFamily: 'Consolas',
                    color: _greenMain,
                  ),
                ),
              ),
          ],
        ],
      ),
    );
  }

  Widget _buildOnboardingWizard(bool isDesktop) {
    final isAdminRole = _onboardingRole == 'admin';
    final stepTitles = isAdminRole
        ? <String>['Identity & Role', 'Admin Entity', 'OS Experience', 'Ready & Support']
        : <String>['Identity & Role', 'OS Experience', 'Ready & Support'];
    final totalSteps = stepTitles.length;
    final currentTitle = stepTitles[_onboardingStep.clamp(0, totalSteps - 1)];

    return Center(
      child: ConstrainedBox(
        constraints: BoxConstraints(maxWidth: isDesktop ? 560 : 440),
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(20),
          child: Container(
            padding: const EdgeInsets.all(20),
            decoration: BoxDecoration(
              color: _bgCard,
              borderRadius: BorderRadius.circular(16),
              border: Border.all(color: _borderSubtle),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: <Widget>[
                Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Text(
                      'Welcome to AdSinkDNS',
                      style: TextStyle(
                        fontSize: 20,
                        fontWeight: FontWeight.w700,
                        color: _textMain,
                      ),
                    ),
                    const SizedBox(height: 4),
                    Text(
                      'Step ${_onboardingStep + 1} of $totalSteps: $currentTitle',
                      style: const TextStyle(fontSize: 12.5, color: _greenMain),
                    ),
                    if (_deviceId.isNotEmpty) ...<Widget>[
                      const SizedBox(height: 4),
                      Text(
                        'Device ID: $_deviceId',
                        style: TextStyle(fontSize: 11, color: _textSub),
                      ),
                    ],
                  ],
                ),
                const SizedBox(height: 16),
                if (_onboardingStep == 0) ...<Widget>[
                  Text(
                    'Unique Pseudo / Device Name',
                    style: TextStyle(
                      fontSize: 13,
                      fontWeight: FontWeight.w600,
                      color: _textMain,
                    ),
                  ),
                  const SizedBox(height: 6),
                  TextField(
                    key: const Key('onboarding_device_name_input'),
                    controller: _deviceNameController,
                    style: TextStyle(fontSize: 13, color: _textMain),
                    decoration: InputDecoration(
                      hintText: 'Enter unique pseudo',
                      hintStyle: TextStyle(fontSize: 12, color: _textSub),
                      filled: true,
                      fillColor: _bgInput,
                      contentPadding: const EdgeInsets.symmetric(
                        horizontal: 12,
                        vertical: 10,
                      ),
                      border: OutlineInputBorder(
                        borderRadius: BorderRadius.circular(8),
                        borderSide: BorderSide(color: _borderSubtle),
                      ),
                      enabledBorder: OutlineInputBorder(
                        borderRadius: BorderRadius.circular(8),
                        borderSide: BorderSide(color: _borderSubtle),
                      ),
                    ),
                  ),
                  const SizedBox(height: 12),
                  _buildOnboardingOptionCard(
                    optionKey: const Key('onboarding_role_user_btn'),
                    selected: _onboardingRole == 'user',
                    title: 'User',
                    subtitle:
                        'Standard local DNS protection. You can optionally join an organization later in Sync.',
                    onTap: () => setState(() => _onboardingRole = 'user'),
                  ),
                  _buildOnboardingOptionCard(
                    optionKey: const Key('onboarding_role_admin_btn'),
                    selected: _onboardingRole == 'admin',
                    title: 'Admin',
                    subtitle:
                        'Create or join an Admin entity with encrypted credentials and 2FA.',
                    onTap: () => setState(() => _onboardingRole = 'admin'),
                  ),
                ] else if (isAdminRole && _onboardingStep == 1) ...<Widget>[
                  _buildOnboardingOptionCard(
                    optionKey: const Key('onboarding_admin_create_entity_btn'),
                    selected: _onboardingAdminSubMode == 'create',
                    title: 'Create an Entity',
                    subtitle:
                        'Set up a new encrypted Admin space (Email + Password)',
                    onTap: () =>
                        setState(() => _onboardingAdminSubMode = 'create'),
                  ),
                  _buildOnboardingOptionCard(
                    optionKey: const Key('onboarding_admin_join_entity_btn'),
                    selected: _onboardingAdminSubMode == 'join',
                    title: 'Join an Existing Entity',
                    subtitle:
                        'You must be connected to the same Wi-Fi network as a current Admin',
                    onTap: () =>
                        setState(() => _onboardingAdminSubMode = 'join'),
                  ),
                  const SizedBox(height: 10),
                  TextField(
                    key: const Key('onboarding_admin_email_input'),
                    controller: _adminEmailController,
                    style: TextStyle(fontSize: 13, color: _textMain),
                    decoration: InputDecoration(
                      labelText: 'Admin Email (required)',
                      labelStyle: TextStyle(fontSize: 12, color: _textSub),
                      filled: true,
                      fillColor: _bgInput,
                    ),
                  ),
                  const SizedBox(height: 8),
                  TextField(
                    key: const Key('onboarding_admin_password_input'),
                    controller: _adminPasswordController,
                    obscureText: true,
                    style: TextStyle(fontSize: 13, color: _textMain),
                    decoration: InputDecoration(
                      labelText: 'Password (min 8 chars)',
                      labelStyle: TextStyle(fontSize: 12, color: _textSub),
                      filled: true,
                      fillColor: _bgInput,
                    ),
                  ),
                  const SizedBox(height: 8),
                  if (_onboardingAdminSubMode == 'create') ...<Widget>[
                    TextField(
                      key: const Key('onboarding_admin_confirm_input'),
                      controller: _adminPasswordConfirmController,
                      obscureText: true,
                      style: TextStyle(fontSize: 13, color: _textMain),
                      decoration: InputDecoration(
                        labelText: 'Confirm Password',
                        labelStyle: TextStyle(fontSize: 12, color: _textSub),
                        filled: true,
                        fillColor: _bgInput,
                      ),
                    ),
                    const SizedBox(height: 8),
                    _buildSettingToggleCard(
                      toggleKey: const Key('onboarding_remember_unlock_toggle'),
                      title: 'Do not ask for password at startup',
                      subtitle:
                          'Seals a local unlock token to this device ID (unchecked by default)',
                      value: _onboardingRememberUnlock,
                      onChanged: (v) =>
                          setState(() => _onboardingRememberUnlock = v),
                    ),
                  ] else ...<Widget>[
                    TextField(
                      key: const Key('onboarding_2fa_approval_input'),
                      controller: _elevApprovalJsonController,
                      style: TextStyle(fontSize: 12, color: _textMain),
                      decoration: InputDecoration(
                        labelText: 'Encrypted 2FA Approval Payload',
                        labelStyle: TextStyle(fontSize: 12, color: _textSub),
                        filled: true,
                        fillColor: _bgInput,
                      ),
                    ),
                    const SizedBox(height: 8),
                    TextField(
                      key: const Key('onboarding_2fa_code_input'),
                      controller: _elevCode2faController,
                      style: TextStyle(fontSize: 13, color: _textMain),
                      decoration: InputDecoration(
                        labelText: '6-digit 2FA Code from Current Admin',
                        labelStyle: TextStyle(fontSize: 12, color: _textSub),
                        filled: true,
                        fillColor: _bgInput,
                      ),
                    ),
                  ],
                ] else if ((isAdminRole && _onboardingStep == 2) ||
                    (!isAdminRole && _onboardingStep == 1)) ...<Widget>[
                  Text(
                    'Recommended OS setup for this device:',
                    style: TextStyle(fontSize: 13, color: _textMain),
                  ),
                  const SizedBox(height: 10),
                  if (_isAndroid) ...<Widget>[
                    _buildSettingToggleCard(
                      toggleKey: const Key('onboarding_startup_toggle'),
                      title: 'Launch at Startup (Start on Boot)',
                      subtitle:
                          'Resume VPN DNS protection automatically after device reboot',
                      value: _launchAtStartup,
                      onChanged: (_) => _toggleLaunchAtStartup(),
                    ),
                    _buildSettingToggleCard(
                      toggleKey: const Key('onboarding_notif_toggle'),
                      title: 'Notifications',
                      subtitle:
                          'Show live VPN status notification (interruption alerts remain active)',
                      value: _androidNotificationsEnabled,
                      onChanged: (_) => _toggleAndroidNotifications(),
                    ),
                    _buildAndroidKeepAliveCard(),
                  ] else if (_isIOS) ...<Widget>[
                    _buildSettingToggleCard(
                      toggleKey: const Key('onboarding_startup_toggle'),
                      title: 'Launch at Startup (Auto-Reconnect)',
                      subtitle:
                          'Keep DNS protection active automatically on device start',
                      value: _launchAtStartup,
                      onChanged: (_) => _toggleLaunchAtStartup(),
                    ),
                    _buildSettingToggleCard(
                      toggleKey: const Key('onboarding_notif_toggle'),
                      title: 'iOS Notifications',
                      subtitle:
                          'Show DNS shield alerts and VPN status notifications',
                      value: _androidNotificationsEnabled,
                      onChanged: (_) => _toggleAndroidNotifications(),
                    ),
                    Text(
                      'iOS VPN Profile: allow local DNS NetworkExtension when prompted.',
                      style: TextStyle(fontSize: 12, color: _textSub),
                    ),
                  ] else ...<Widget>[
                    _buildSettingToggleCard(
                      toggleKey: const Key('onboarding_startup_toggle'),
                      title: 'Launch at Startup',
                      subtitle:
                          'Start AdSinkDNS automatically on login with saved settings',
                      value: _launchAtStartup,
                      onChanged: (_) => _toggleLaunchAtStartup(),
                    ),
                    _buildSettingToggleCard(
                      toggleKey: const Key('onboarding_tray_toggle'),
                      title: 'Open in Background (System Tray)',
                      subtitle:
                          'Keep DNS filtering running in tray when closing window',
                      value: _openInBackground,
                      onChanged: (_) => _toggleOpenInBackground(),
                    ),
                  ],
                ] else ...<Widget>[
                  Text(
                    isAdminRole
                        ? 'AdSinkDNS is ready in Admin mode.'
                        : 'AdSinkDNS is ready in User mode. You can join an organization anytime from the Sync tab.',
                    style: TextStyle(fontSize: 12.5, color: _textSub, height: 1.4),
                  ),
                  const SizedBox(height: 12),
                  _buildSupportCard(),
                ],
                const SizedBox(height: 18),
                Row(
                  mainAxisAlignment: MainAxisAlignment.spaceBetween,
                  children: <Widget>[
                    if (_onboardingStep > 0)
                      _buildActionButton(
                        key: const Key('onboarding_back_btn'),
                        label: 'Back',
                        primary: false,
                        onTap: () => setState(() => _onboardingStep -= 1),
                      )
                    else
                      const SizedBox.shrink(),
                    _buildActionButton(
                      key: const Key('onboarding_next_btn'),
                      label: _onboardingStep == totalSteps - 1
                          ? 'Finish Setup'
                          : 'Next',
                      primary: true,
                      onTap: () async {
                        if (_onboardingStep == 0) {
                          final pseudo = _deviceNameController.text.trim();
                          if (pseudo.isEmpty) {
                            _showStatusBanner('Enter a unique pseudo first.',
                                isError: true);
                            return;
                          }
                          await _saveDeviceName(pseudo);
                          if (!mounted) return;
                          setState(() => _onboardingStep = 1);
                          return;
                        }
                        if (isAdminRole && _onboardingStep == 1) {
                          final eng = widget.engine;
                          if (_onboardingAdminSubMode == 'create') {
                            if (_adminPasswordController.text !=
                                _adminPasswordConfirmController.text) {
                              _showStatusBanner('Passwords do not match.',
                                  isError: true);
                              return;
                            }
                            if (eng != null) {
                              try {
                                final dash = await eng.setupAdminAccount(
                                  pseudo: _deviceNameController.text.trim(),
                                  email: _adminEmailController.text.trim(),
                                  password: _adminPasswordController.text,
                                  rememberUnlock: _onboardingRememberUnlock,
                                );
                                if (!mounted) return;
                                setState(() => _applyDashboardDto(dash));
                              } catch (e) {
                                if (mounted) {
                                  _showStatusBanner('Admin setup error: $e',
                                      isError: true);
                                }
                                return;
                              }
                            }
                          }
                          if (!mounted) return;
                          setState(() => _onboardingStep = 2);
                          return;
                        }
                        if (_onboardingStep < totalSteps - 1) {
                          setState(() => _onboardingStep += 1);
                          return;
                        }
                        if (!isAdminRole) {
                          await _setDeviceRole('user');
                        }
                        await _completeOnboarding();
                      },
                    ),
                  ],
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildOnboardingOptionCard({
    required Key optionKey,
    required bool selected,
    required String title,
    required String subtitle,
    required VoidCallback onTap,
  }) {
    return _buildClickable(
      key: optionKey,
      onTap: onTap,
      child: Container(
        margin: const EdgeInsets.only(bottom: 7),
        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 9),
        decoration: BoxDecoration(
          color: selected ? _greenMain.withValues(alpha: 0.14) : _bgInput,
          borderRadius: BorderRadius.circular(10),
          border: Border.all(
            color: selected ? _greenMain : _borderSubtle,
          ),
        ),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            Text(
              title,
              style: TextStyle(
                fontSize: 12.5,
                fontWeight: FontWeight.w600,
                color: _textMain,
              ),
            ),
            Text(
              subtitle,
              style: TextStyle(fontSize: 11, color: _textSub),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildAdminLockScreen(bool isDesktop) {
    return Center(
      child: ConstrainedBox(
        constraints: BoxConstraints(maxWidth: isDesktop ? 440 : 380),
        child: Container(
          margin: const EdgeInsets.all(20),
          padding: const EdgeInsets.all(20),
          decoration: BoxDecoration(
            color: _bgCard,
            borderRadius: BorderRadius.circular(16),
            border: Border.all(color: _borderSubtle),
          ),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              Text(
                'Admin Locked',
                style: TextStyle(
                  fontSize: 19,
                  fontWeight: FontWeight.w700,
                  color: _textMain,
                ),
              ),
              const SizedBox(height: 6),
              Text(
                'DNS protection remains active in the background. Enter your Admin password to unlock.',
                style: TextStyle(fontSize: 12, color: _textSub),
              ),
              const SizedBox(height: 12),
              TextField(
                key: const Key('admin_unlock_password_input'),
                controller: _unlockPasswordController,
                obscureText: true,
                style: TextStyle(fontSize: 13, color: _textMain),
                decoration: InputDecoration(
                  labelText: 'Admin Password',
                  labelStyle: TextStyle(fontSize: 12, color: _textSub),
                  filled: true,
                  fillColor: _bgInput,
                ),
              ),
              const SizedBox(height: 14),
              _buildActionButton(
                key: const Key('admin_unlock_submit_btn'),
                label: 'Unlock Admin',
                primary: true,
                onTap: () async {
                  final eng = widget.engine;
                  if (eng == null) {
                    setState(() => _isAdminLocked = false);
                    return;
                  }
                  try {
                    final dash = await eng.unlockAdmin(
                      password: _unlockPasswordController.text,
                    );
                    if (!mounted) return;
                    _unlockPasswordController.clear();
                    setState(() => _applyDashboardDto(dash));
                  } catch (e) {
                    if (mounted) {
                      _showStatusBanner('Unlock failed: $e', isError: true);
                    }
                  }
                },
              ),
            ],
          ),
        ),
      ),
    );
  }

  Future<void> _refreshAndroidKeepAliveStatus() async {
    if (kIsWeb || defaultTargetPlatform != TargetPlatform.android) return;
    try {
      final raw = await _vpnChannel
          .invokeMapMethod<String, dynamic>('getKeepAliveStatus');
      if (raw == null || !mounted) return;
      final alwaysOn = raw['alwaysOnVpn'] == true;
      final batteryOk = raw['batteryUnrestricted'] == true;
      if (alwaysOn != _alwaysOnVpnEnabled ||
          batteryOk != _batteryUnrestricted) {
        setState(() {
          _alwaysOnVpnEnabled = alwaysOn;
          _batteryUnrestricted = batteryOk;
        });
      }
    } catch (_) {}
  }

  Future<void> _openAndroidVpnSettings() async {
    if (kIsWeb || defaultTargetPlatform != TargetPlatform.android) return;
    try {
      await _vpnChannel.invokeMethod<bool>('openVpnSettings');
    } catch (_) {
      _showStatusBanner('Could not open Android VPN settings.', isError: true);
    }
  }

  Future<void> _openAndroidBatterySettings() async {
    if (kIsWeb || defaultTargetPlatform != TargetPlatform.android) return;
    try {
      await _vpnChannel.invokeMethod<bool>('openBatterySettings');
    } catch (_) {
      _showStatusBanner('Could not open Android App settings.', isError: true);
    }
  }

  Widget _buildKeepAliveSettingButton({
    required Key buttonKey,
    required String label,
    required bool configured,
    required VoidCallback onTap,
  }) {
    final bgColor = configured
        ? _bgInput.withValues(alpha: 0.55)
        : _greenMain.withValues(alpha: 0.14);
    final borderColor = configured
        ? _borderSubtle
        : _greenMain.withValues(alpha: 0.45);
    final textColor = configured ? _textSub : _textMain;

    return Expanded(
      child: SizedBox(
        height: 42,
        child: Material(
          color: bgColor,
          borderRadius: BorderRadius.circular(10),
          child: InkWell(
            key: buttonKey,
            mouseCursor: WidgetStateMouseCursor.clickable,
            borderRadius: BorderRadius.circular(10),
            onTap: configured ? null : onTap,
            child: Container(
              padding: const EdgeInsets.symmetric(horizontal: 10),
              decoration: BoxDecoration(
                borderRadius: BorderRadius.circular(10),
                border: Border.all(color: borderColor),
              ),
              child: Row(
                mainAxisAlignment: MainAxisAlignment.center,
                children: <Widget>[
                  if (configured) ...<Widget>[
                    const Icon(
                      Icons.check_circle_outline,
                      size: 16,
                      color: _greenMain,
                    ),
                    const SizedBox(width: 6),
                  ],
                  Flexible(
                    child: Text(
                      label,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        fontSize: 12,
                        fontWeight: FontWeight.w600,
                        color: textColor,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildAndroidKeepAliveCard() {
    return Container(
      margin: const EdgeInsets.only(bottom: 9),
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: _bgCard,
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: _borderSubtle),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Row(
            children: <Widget>[
              const Icon(Icons.verified_user_outlined, size: 17, color: _greenMain),
              const SizedBox(width: 8),
              Expanded(
                child: Text(
                  'Keep Protection Alive (Always-on VPN)',
                  style: TextStyle(
                    fontSize: 13,
                    fontWeight: FontWeight.w600,
                    color: _textMain,
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 6),
          Text(
            'To prevent system cleaners (such as Clear All on HyperOS/MIUI) from stopping the DNS shield, enable Always-on VPN for AdSinkDNS or disable battery restrictions.',
            style: TextStyle(fontSize: 11.5, color: _textSub, height: 1.35),
          ),
          const SizedBox(height: 10),
          Row(
            children: <Widget>[
              _buildKeepAliveSettingButton(
                buttonKey: const Key('open_vpn_settings_btn'),
                label: 'Always-on VPN',
                configured: _alwaysOnVpnEnabled,
                onTap: _openAndroidVpnSettings,
              ),
              const SizedBox(width: 8),
              _buildKeepAliveSettingButton(
                buttonKey: const Key('open_battery_settings_btn'),
                label: 'Battery Settings',
                configured: _batteryUnrestricted,
                onTap: _openAndroidBatterySettings,
              ),
            ],
          ),
        ],
      ),
    );
  }

  Widget _buildRoleSelectorCard() {
    return Container(
      margin: const EdgeInsets.only(bottom: 9),
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: _bgCard,
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: _borderSubtle),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Text(
            'Device Role',
            style: TextStyle(
              fontSize: 13.5,
              fontWeight: FontWeight.w600,
              color: _textMain,
            ),
          ),
          const SizedBox(height: 3),
          Text(
            _isUserRole
                ? 'User mode: receives rules from Admin, policy edits locked'
                : 'Admin mode: manages rules and syncs User devices',
            style: TextStyle(fontSize: 11.5, color: _textSub),
          ),
          const SizedBox(height: 10),
          Row(
            children: <Widget>[
              Expanded(
                child: _buildActionButton(
                  key: const Key('role_admin_btn'),
                  label: 'Admin',
                  primary: !_isUserRole,
                  onTap: () => _setDeviceRole('admin'),
                ),
              ),
              const SizedBox(width: 8),
              Expanded(
                child: _buildActionButton(
                  key: const Key('role_user_btn'),
                  label: 'User',
                  primary: _isUserRole,
                  onTap: () => _setDeviceRole('user'),
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }

  Widget _buildSupportCard() {
    return Container(
      margin: const EdgeInsets.only(bottom: 9),
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: _bgCard,
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: _borderSubtle),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Text(
            'Support & Bug Reports',
            style: TextStyle(
              fontSize: 13.5,
              fontWeight: FontWeight.w600,
              color: _textMain,
            ),
          ),
          const SizedBox(height: 4),
          Text(
            'Support development or report issues directly on GitHub.',
            style: TextStyle(fontSize: 11.5, color: _textSub),
          ),
          const SizedBox(height: 10),
          Row(
            children: <Widget>[
              Expanded(
                child: _buildClickable(
                  key: const Key('donate_btn'),
                  behavior: HitTestBehavior.opaque,
                  onTap: () => _openExternalUrl('https://buymeacoffee.com/gilnett'),
                  child: Container(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 12,
                      vertical: 9,
                    ),
                    decoration: BoxDecoration(
                      color: const Color(0xFFFFDD00),
                      borderRadius: BorderRadius.circular(7),
                    ),
                    child: const Row(
                      mainAxisAlignment: MainAxisAlignment.center,
                      children: <Widget>[
                        SizedBox(
                          width: 16,
                          height: 16,
                          child: CustomPaint(painter: _BuyMeACoffeeLogoPainter()),
                        ),
                        SizedBox(width: 8),
                        Flexible(
                          child: Text(
                            'Donate',
                            overflow: TextOverflow.ellipsis,
                            style: TextStyle(
                              fontSize: 12,
                              fontWeight: FontWeight.w700,
                              color: Color(0xFF0A0F0D),
                            ),
                          ),
                        ),
                      ],
                    ),
                  ),
                ),
              ),
              const SizedBox(width: 8),
              Expanded(
                child: _buildClickable(
                  key: const Key('github_bug_btn'),
                  behavior: HitTestBehavior.opaque,
                  onTap: () => _openExternalUrl('https://github.com/gilnett'),
                  child: Container(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 12,
                      vertical: 9,
                    ),
                    decoration: BoxDecoration(
                      color: _isDark
                          ? const Color(0xFF1E242B)
                          : const Color(0xFFE5E7EB),
                      borderRadius: BorderRadius.circular(7),
                      border: Border.all(
                        color: _isDark
                            ? const Color(0xFF2E3640)
                            : const Color(0xFFCBD5E1),
                      ),
                    ),
                    child: Row(
                      mainAxisAlignment: MainAxisAlignment.center,
                      children: <Widget>[
                        SizedBox(
                          width: 16,
                          height: 16,
                          child: CustomPaint(
                            painter: _GitHubLogoPainter(color: _textMain),
                          ),
                        ),
                        const SizedBox(width: 8),
                        Flexible(
                          child: Text(
                            'GitHub / Bugs',
                            overflow: TextOverflow.ellipsis,
                            style: TextStyle(
                              fontSize: 12,
                              fontWeight: FontWeight.w600,
                              color: _textMain,
                            ),
                          ),
                        ),
                      ],
                    ),
                  ),
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }

  void _rebuildLocalSyncCode() {
    final activeIds =
        _filterCatalog.where((c) => c.enabled).map((c) => c.id).join(',');
    final urls =
        _customFilterUrls.where((u) => u.enabled).map((u) => u.url).join(',');
    final doms =
        _customDomains.where((d) => d.enabled).map((d) => d.domain).join(',');
    final inc = _syncIncludeSettings ? '1' : '0';
    final ks = _killSwitchArmed ? '1' : '0';
    final ss = _safeSearchEnabled ? '1' : '0';
    final sc = _screenOffCutoff ? '1' : '0';
    final th = _isDark ? 'DARK' : 'LIGHT';
    _syncCodePs1 =
        'PS1:F=$activeIds;U=$urls;D=$doms;INC=$inc;KS=$ks;SS=$ss;SC=$sc;TH=$th;SIG=9f8a7c2e4b10d3f1';
    _syncCodeController.text = _syncCodePs1;

    final eng = widget.engine;
    if (eng != null) {
      eng.configSyncExport(includeSettings: _syncIncludeSettings).then((exp) {
        if (!mounted) return;
        setState(() {
          _syncCodePs1 = exp.syncCode;
          _syncCodeController.text = exp.syncCode;
          _qrMatrixWidth = exp.qrMatrixWidth;
          _qrMatrixModules = exp.qrMatrixModules;
        });
      }).catchError((_) {});
    }
  }

  bool _isDisallowedQuishingScheme(String raw) {
    final probe = raw.trim().toLowerCase();
    const badSchemes = <String>[
      'http://',
      'https://',
      'javascript:',
      'vbscript:',
      'intent:',
      'file://',
      'tel:',
      'sms:',
      'mailto:',
      'data:',
    ];
    for (final scheme in badSchemes) {
      if (probe.startsWith(scheme)) {
        return true;
      }
    }
    return false;
  }

  Future<void> _promptAcceptAdminSyncDialog(
    ConfigSyncInspectDto inspected,
    String rawPayload,
  ) async {
    if (!mounted) return;
    final adminName = inspected.devName.trim().isEmpty
        ? 'Admin'
        : inspected.devName.trim();
    final listsCount =
        inspected.filterIds.length + inspected.customFilterUrls.length;
    final rulesCount = inspected.customDomains.length;
    final dialogContext = _navigatorKey.currentContext ?? context;
    final accepted = await showDialog<bool>(
      context: dialogContext,
      builder: (dialogCtx) => AlertDialog(
        title: const Text('Accept Admin Sync'),
        content: Text(
          'Accept sync from Admin "$adminName" ($rulesCount custom rules, $listsCount filter lists) and enable automatic synchronization?',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(dialogCtx).pop(false),
            child: const Text('Cancel'),
          ),
          FilledButton(
            key: const Key('accept_admin_sync_btn'),
            onPressed: () => Navigator.of(dialogCtx).pop(true),
            child: const Text('Accept & Sync'),
          ),
        ],
      ),
    );
    if (accepted != true || !mounted) {
      if (mounted) {
        setState(() {
          _inspectedSyncPayload = null;
        });
      }
      return;
    }

    await _applyStagedSyncPayload(
      SyncApplyMode.replace,
      rawPayload: rawPayload,
    );
    final eng = widget.engine;
    if (eng != null) {
      try {
        if (!_lanSyncEnabled) {
          final lanDto = await eng.setLanSyncEnabled(enabled: true);
          if (mounted) _applyDashboardDto(lanDto);
        }
        if (!_autoSyncEnabled) {
          final autoDto = await eng.setAutoSyncEnabled(enabled: true);
          if (mounted) _applyDashboardDto(autoDto);
        }
      } catch (e) {
        if (mounted) {
          _showStatusBanner(e.toString(), isError: true);
        }
      }
    }
    _pasteSyncCodeController.clear();
    if (mounted) {
      setState(() {
        _recordSyncActivity('Synced from $adminName');
      });
    }
    _startLanPeerEventLoop();
  }

  Future<void> _inspectAndStageSyncCode(String rawInput) async {
    final trimmed = rawInput.trim();
    if (trimmed.isEmpty) {
      _showStatusBanner('Sync payload cannot be empty', isError: true);
      return;
    }
    if (_isDisallowedQuishingScheme(trimmed)) {
      _showStatusBanner(
        'OWASP Anti-Quishing Guard: Rejected disallowed executable/web URI scheme',
        isError: true,
      );
      return;
    }

    final eng = widget.engine;
    if (eng != null) {
      try {
        final inspected = await eng.configSyncInspect(rawPayload: trimmed);
        if (!mounted) return;
        setState(() {
          _inspectedSyncPayload = inspected;
        });
        await _promptAcceptAdminSyncDialog(inspected, trimmed);
        return;
      } catch (e) {
        _showStatusBanner(e.toString(), isError: true);
        return;
      }
    }

    if (!trimmed.startsWith('PS1:') && !trimmed.startsWith('{')) {
      _showStatusBanner(
        'Malformed Config Sync code: expected PS1:... or signed QR JSON',
        isError: true,
      );
      return;
    }

    final parsedIds = <int>[1, 2, 3, 4];
    final parsedUrls = <String>['https://adaway.org/hosts.txt'];
    final parsedDoms = <String>['telemetry.custom-app.io'];

    if (trimmed.startsWith('PS1:')) {
      final body = trimmed.substring(4);
      for (final part in body.split(';')) {
        if (part.startsWith('F=')) {
          final rawIds = part
              .substring(2)
              .split(',')
              .map((s) => int.tryParse(s.trim()))
              .whereType<int>()
              .where((id) => id >= 1 && id <= 5)
              .toList();
          if (rawIds.isNotEmpty) {
            parsedIds
              ..clear()
              ..addAll(rawIds);
          }
        } else if (part.startsWith('U=')) {
          final rawUrls = part
              .substring(2)
              .split(',')
              .map((s) => s.trim())
              .where((s) => s.startsWith('https://'))
              .toList();
          parsedUrls
            ..clear()
            ..addAll(rawUrls);
        } else if (part.startsWith('D=')) {
          final rawDoms = part
              .substring(2)
              .split(',')
              .map((s) => s.trim())
              .where((s) => s.isNotEmpty)
              .toList();
          parsedDoms
            ..clear()
            ..addAll(rawDoms);
        }
      }
    }

    final includeSettings = !trimmed.contains('INC=0');
    final fallbackInspected = ConfigSyncInspectDto(
      devName: 'Desktop-Windows-PC',
      ts: DateTime.now().millisecondsSinceEpoch ~/ 1000,
      darkTheme: !trimmed.contains('TH=LIGHT'),
      killSwitch: !trimmed.contains('KS=0'),
      screenOffCutoff: !trimmed.contains('SC=0'),
      safeSearch: !trimmed.contains('SS=0'),
      includeSettings: includeSettings,
      filterIds: parsedIds,
      customFilterUrls: parsedUrls,
      customDomains: parsedDoms,
      lanIp: _lanSyncEnabled ? '192.168.1.42' : null,
      lanPort: _lanSyncEnabled ? 42424 : null,
    );
    if (_isPairedUser && fallbackInspected.devName != _lastSyncPeerName) {
      _showStatusBanner(
        'Only sync codes from your paired Admin ($_lastSyncPeerName) are allowed',
        isError: true,
      );
      return;
    }
    setState(() {
      _inspectedSyncPayload = fallbackInspected;
    });
    await _promptAcceptAdminSyncDialog(fallbackInspected, trimmed);
  }

  Future<void> _applyStagedSyncPayload(
    SyncApplyMode mode, {
    String? rawPayload,
  }) async {
    final candidate = (rawPayload ?? '').trim();
    final pasted = _pasteSyncCodeController.text.trim();
    final raw = candidate.isNotEmpty
        ? candidate
        : (pasted.isNotEmpty ? pasted : _syncCodeController.text.trim());
    final modeStr = mode == SyncApplyMode.replace ? 'Replace' : 'Merge';

    final eng = widget.engine;
    if (eng != null) {
      try {
        final dash = await eng.configSyncApply(
          rawPayload: raw,
          mode: modeStr,
        );
        final exported = await eng.configSyncExport();
        if (!mounted) return;
        setState(() {
          _applyDashboardDto(dash);
          _applyExportDto(exported);
          _inspectedSyncPayload = null;
        });
        _showStatusBanner('Applied Config Sync in $modeStr mode.');
        return;
      } catch (e) {
        _showStatusBanner(e.toString(), isError: true);
        return;
      }
    }

    if (_inspectedSyncPayload == null) {
      await _inspectAndStageSyncCode(raw);
    }
    final staged = _inspectedSyncPayload;
    if (staged == null) return;

    setState(() {
      if (mode == SyncApplyMode.replace) {
        _filterCatalog = _filterCatalog
            .map(
              (c) => FilterCatalogEntryDto(
                id: c.id,
                name: c.name,
                url: c.url,
                rulesCount: c.rulesCount,
                enabled: staged.filterIds.contains(c.id),
              ),
            )
            .toList();
        _customFilterUrls = staged.customFilterUrls
            .map(
              (u) => CustomFilterUrlDto(
                url: u,
                enabled: true,
                rulesCount: 8400,
              ),
            )
            .toList();
        _customDomains = staged.customDomains
            .map((d) => CustomDomainRuleDto(domain: d, enabled: true))
            .toList();
      } else {
        _filterCatalog = _filterCatalog
            .map(
              (c) => FilterCatalogEntryDto(
                id: c.id,
                name: c.name,
                url: c.url,
                rulesCount: c.rulesCount,
                enabled: c.enabled || staged.filterIds.contains(c.id),
              ),
            )
            .toList();
        for (final u in staged.customFilterUrls) {
          if (!_customFilterUrls.any((item) => item.url == u)) {
            _customFilterUrls.add(
              CustomFilterUrlDto(url: u, enabled: true, rulesCount: 8400),
            );
          }
        }
        for (final d in staged.customDomains) {
          if (!_customDomains.any((item) => item.domain == d)) {
            _customDomains.add(CustomDomainRuleDto(domain: d, enabled: true));
          }
        }
      }
      if (staged.includeSettings) {
        _theme = staged.darkTheme
            ? ThemeModePreference.dark
            : ThemeModePreference.light;
        _killSwitchArmed = staged.killSwitch;
        _screenOffCutoff = staged.screenOffCutoff;
        _safeSearchEnabled = staged.safeSearch;
      }
      _lastSyncPeerName = staged.devName;
      _lastSyncAtUnix = DateTime.now().millisecondsSinceEpoch ~/ 1000;
      if (_isUserRole) {
        _lanSyncEnabled = true;
      }
      _inspectedSyncPayload = null;
      _rebuildLocalSyncCode();
    });
    _showStatusBanner('Applied Config Sync in $modeStr mode.');
  }

  Future<void> _stopLiveQrScanIfActive() async {
    final sub = _qrFramesSub;
    _qrFramesSub = null;
    if (sub != null) {
      await sub.cancel();
    }
    _isDecodingQrFrame = false;
  }

  Future<void> _startAospLiveQrFallback() async {
    final eng = widget.engine;
    if (eng == null) {
      _showStatusBanner(
        'Sync engine is not ready yet. Please retry.',
        isError: true,
      );
      return;
    }
    await _stopLiveQrScanIfActive();
    _qrFramesSub = _qrCameraFramesChannel.receiveBroadcastStream().listen(
      (dynamic event) async {
        if (event is! Map) return;
        final kind = event['event'] as String?;
        if (kind == 'cancelled') {
          await _stopLiveQrScanIfActive();
          return;
        }
        if (kind == 'error') {
          final msg = (event['message'] as String?) ?? 'Camera scan error';
          await _stopLiveQrScanIfActive();
          if (mounted) {
            _showStatusBanner(msg, isError: true);
          }
          return;
        }
        if (kind != 'frame' || _isDecodingQrFrame) return;
        final rawBytes = event['bytes'];
        if (rawBytes is! Uint8List || rawBytes.isEmpty) return;
        _isDecodingQrFrame = true;
        try {
          final decoded = await eng.decodeQrImageBytes(bytes: rawBytes);
          await _stopLiveQrScanIfActive();
          try {
            await _qrCameraChannel.invokeMethod<bool>('stopLiveScan');
          } catch (_) {}
          if (mounted) {
            await _inspectAndStageSyncCode(decoded);
          }
        } catch (_) {
          // Frame did not contain a readable QR yet; keep scanning automatically.
        } finally {
          _isDecodingQrFrame = false;
        }
      },
      onError: (Object err) async {
        await _stopLiveQrScanIfActive();
        if (mounted) {
          _showStatusBanner(
            'Camera QR scanner error: $err',
            isError: true,
          );
        }
      },
    );

    try {
      final started = await _qrCameraChannel.invokeMethod<bool>(
        'startLiveScan',
        <String, Object?>{'intervalMs': 300},
      );
      if (started != true) {
        await _stopLiveQrScanIfActive();
      }
    } on PlatformException catch (e) {
      await _stopLiveQrScanIfActive();
      _showStatusBanner(
        e.message ?? 'Camera QR scanner could not be started.',
        isError: true,
      );
    } catch (e) {
      await _stopLiveQrScanIfActive();
      _showStatusBanner(
        'Camera QR scanner error: $e',
        isError: true,
      );
    }
  }

  Future<void> _triggerPhoneQrScanner() async {
    if (!kIsWeb && defaultTargetPlatform == TargetPlatform.android) {
      try {
        final decoded =
            await _qrCameraChannel.invokeMethod<String>('scanQrCode');
        if (decoded == null || decoded.trim().isEmpty) {
          return;
        }
        await _inspectAndStageSyncCode(decoded);
        return;
      } on PlatformException catch (e) {
        if (e.code == 'SCANNER_UNAVAILABLE') {
          await _startAospLiveQrFallback();
          return;
        }
        _showStatusBanner(
          e.message ?? 'Could not scan QR code. Please try again.',
          isError: true,
        );
        return;
      } catch (e) {
        _showStatusBanner(
          'Could not read QR code: $e',
          isError: true,
        );
        return;
      }
    }
    _showStatusBanner(
      'Camera QR scanning is available on Android. Paste the Admin sync code below.',
      isError: true,
    );
  }

  Future<void> _toggleTheme() async {
    final next = _isDark
        ? ThemeModePreference.light
        : ThemeModePreference.dark;
    setState(() {
      _theme = next;
      _rebuildLocalSyncCode();
    });
    final eng = widget.engine;
    if (eng != null) {
      try {
        await eng.setThemePreference(theme: next);
      } catch (_) {}
    }
  }

  Future<void> _toggleKillSwitch() async {
    if (_isUserRole) {
      _showStatusBanner('Managed by Admin. Switch role in Settings to edit.');
      return;
    }
    final next = !_killSwitchArmed;
    setState(() {
      _killSwitchArmed = next;
      _rebuildLocalSyncCode();
    });
    final eng = widget.engine;
    if (eng != null) {
      try {
        await eng.setKillSwitch(armed: next);
      } catch (_) {}
    }
  }

  Future<void> _toggleScreenOffCutoff() async {
    if (_isUserRole) {
      _showStatusBanner('Managed by Admin. Switch role in Settings to edit.');
      return;
    }
    final next = !_screenOffCutoff;
    setState(() {
      _screenOffCutoff = next;
      _rebuildLocalSyncCode();
    });
    final eng = widget.engine;
    if (eng != null) {
      try {
        await eng.setScreenOffCutoff(enabled: next);
      } catch (_) {}
    }
  }

  Future<void> _toggleSafeSearch() async {
    if (_isUserRole) {
      _showStatusBanner('Managed by Admin. Switch role in Settings to edit.');
      return;
    }
    final next = !_safeSearchEnabled;
    setState(() {
      _safeSearchEnabled = next;
      _rebuildLocalSyncCode();
    });
    final eng = widget.engine;
    if (eng != null) {
      try {
        await eng.setSafeSearchEnabled(enabled: next);
      } catch (_) {}
    }
  }

  Future<void> _toggleExtendedSafeSearch() async {
    if (_isUserRole) {
      _showStatusBanner('Managed by Admin. Switch role in Settings to edit.');
      return;
    }
    if (!_safeSearchEnabled) {
      _showStatusBanner('Enable Strict SafeSearch DNS first.');
      return;
    }
    final next = !_extendedSafeSearchEnabled;
    setState(() {
      _extendedSafeSearchEnabled = next;
    });
    final eng = widget.engine;
    if (eng != null) {
      try {
        await eng.setExtendedSafesearchEnabled(enabled: next);
      } catch (_) {}
    }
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
              child: !_onboardingCompleted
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

  // ===========================================================================
  // 1. ANDROID MOBILE VIEW (< 720px) — BLOCKADS + HEXAGONAL SHIELD + 5 TABS
  // ===========================================================================
  Widget _buildMobileLayout(BuildContext context) {
    return Stack(
      children: <Widget>[
        Column(
          children: <Widget>[
            _buildMobileTopBar(),
            if (_statusBannerMessage != null) _buildStatusNotificationBanner(),
            Expanded(
              child: SingleChildScrollView(
                padding: const EdgeInsets.fromLTRB(16, 4, 16, 96),
                child: _buildMobileTabBody(),
              ),
            ),
          ],
        ),
        Positioned(
          left: 16,
          right: 16,
          bottom: 14,
          child: _buildMobileFloatingPillBar(),
        ),
      ],
    );
  }

  Widget _buildMobileTopBar() {
    return Padding(
      padding: const EdgeInsets.fromLTRB(20, 14, 20, 6),
      child: Row(
        mainAxisAlignment: MainAxisAlignment.spaceBetween,
        children: <Widget>[
          Row(
            children: <Widget>[
              _buildMobileTopIconButton(
                key: const Key('mob_top_home_btn'),
                icon: Icons.shield_outlined,
                tooltip: 'Shield Home',
                onTap: () => setState(() => _currentTab = AdSinkDnsTab.home),
              ),
              const SizedBox(width: 14),
              _buildMobileTopIconButton(
                key: const Key('mob_top_filters_btn'),
                icon: Icons.layers_outlined,
                tooltip: 'Filter Lists',
                onTap: () => setState(() => _currentTab = AdSinkDnsTab.filters),
              ),
            ],
          ),
          Row(
            children: <Widget>[
              _buildMobileTopIconButton(
                key: const Key('mob_top_sync_btn'),
                icon: Icons.qr_code_scanner_rounded,
                tooltip: 'Config Sync',
                onTap: () => setState(() => _currentTab = AdSinkDnsTab.sync),
              ),
              const SizedBox(width: 14),
              _buildMobileTopIconButton(
                key: const Key('mob_top_logs_btn'),
                icon: Icons.bar_chart_rounded,
                tooltip: 'DNS Query Logs',
                onTap: () => setState(() => _currentTab = AdSinkDnsTab.logs),
              ),
            ],
          ),
        ],
      ),
    );
  }

  Widget _buildMobileTopIconButton({
    required Key key,
    required IconData icon,
    required String tooltip,
    required VoidCallback onTap,
  }) {
    return IconButton(
      key: key,
      onPressed: onTap,
      tooltip: tooltip,
      padding: EdgeInsets.zero,
      constraints: const BoxConstraints(minWidth: 40, minHeight: 40),
      icon: Icon(icon, color: _greenMain, size: 21),
    );
  }

  Widget _buildMobileTabBody() {
    switch (_currentTab) {
      case AdSinkDnsTab.home:
        return _buildMobileHomeTab();
      case AdSinkDnsTab.logs:
        return _buildMobileLogsTab();
      case AdSinkDnsTab.filters:
        return _buildMobileFiltersTab();
      case AdSinkDnsTab.sync:
        return _buildMobileSyncTab();
      case AdSinkDnsTab.settings:
        return _buildMobileSettingsTab();
    }
  }

  Widget _buildMobileHomeTab() {
    return Column(
      children: <Widget>[
        const SizedBox(height: 2),
        Text(
          _shieldActive ? 'Protected' : 'Unprotected',
          key: const Key('mob_status_title'),
          style: TextStyle(
            fontSize: 27,
            fontWeight: FontWeight.w700,
            color: _shieldActive ? _greenMain : _textSub,
            letterSpacing: -0.4,
          ),
        ),
        const SizedBox(height: 3),
        Text(
          _shieldActive
              ? 'Your device is protected from ads & trackers'
              : 'Local DNS filtering is paused',
          key: const Key('mob_status_subtitle'),
          textAlign: TextAlign.center,
          style: TextStyle(fontSize: 13, color: _textSub),
        ),
        const SizedBox(height: 10),
        Container(
          padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
          decoration: BoxDecoration(
            color: _greenPill,
            borderRadius: BorderRadius.circular(999),
          ),
          child: const Row(
            mainAxisSize: MainAxisSize.min,
            children: <Widget>[
              Flexible(
                child: Text(
                  'Local DNS VPN & Filter',
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    color: Color(0xFFE6FFED),
                    fontSize: 11,
                    fontWeight: FontWeight.w600,
                  ),
                ),
              ),
              SizedBox(width: 4),
              Icon(
                Icons.keyboard_arrow_down_rounded,
                size: 14,
                color: Color(0xFFE6FFED),
              ),
            ],
          ),
        ),
        const SizedBox(height: 4),
        SizedBox(
          height: 238,
          child: Stack(
            alignment: Alignment.center,
            children: <Widget>[
              _buildClickable(
                key: const Key('hex_shield_button'),
                behavior: HitTestBehavior.opaque,
                onTap: _toggleShield,
                child: SizedBox(
                  width: 196,
                  height: 196,
                  child: CustomPaint(
                    painter: HexagonalShieldPainter(active: _shieldActive),
                  ),
                ),
              ),
              Positioned(
                top: 22,
                left: 4,
                child: _buildSatelliteChip(
                  key: const Key('chip_dns'),
                  label: 'DNS',
                  dotColor: const Color(0xFF1D4ED8),
                  icon: Icons.dns_rounded,
                  onTap: () => setState(() => _currentTab = AdSinkDnsTab.logs),
                ),
              ),
              Positioned(
                top: 22,
                right: 4,
                child: _buildSatelliteChip(
                  key: const Key('chip_firewall'),
                  label: 'Firewall',
                  dotColor: const Color(0xFFD97706),
                  icon: Icons.shield_outlined,
                  onTap: () =>
                      setState(() => _currentTab = AdSinkDnsTab.settings),
                ),
              ),
              Positioned(
                bottom: 20,
                left: 4,
                child: _buildSatelliteChip(
                  key: const Key('chip_sync'),
                  label: 'Sync',
                  dotColor: const Color(0xFF7C3AED),
                  icon: Icons.call_made_rounded,
                  onTap: () => setState(() => _currentTab = AdSinkDnsTab.sync),
                ),
              ),
              Positioned(
                bottom: 20,
                right: 4,
                child: _buildSatelliteChip(
                  key: const Key('chip_lists'),
                  label: '$_activeListsCount Lists',
                  dotColor: const Color(0xFF15803D),
                  icon: Icons.layers_outlined,
                  onTap: () =>
                      setState(() => _currentTab = AdSinkDnsTab.filters),
                ),
              ),
            ],
          ),
        ),
        const SizedBox(height: 4),
        Row(
          children: <Widget>[
            Expanded(
              child: _buildMobileKpiHistogramCard(
                key: const Key('mob_kpi_total'),
                icon: Icons.show_chart_rounded,
                iconColor: _blueStat,
                value: '$_totalQueries',
                label: 'Total Queries',
                barColor: _blueStat,
                barHeights: const <double>[5, 8, 12, 16, 11, 9, 22],
                onTap: () => setState(() => _currentTab = AdSinkDnsTab.logs),
              ),
            ),
            const SizedBox(width: 10),
            Expanded(
              child: _buildMobileKpiHistogramCard(
                key: const Key('mob_kpi_blocked'),
                icon: Icons.block_rounded,
                iconColor: _redBlock,
                value: '$_blockedQueries',
                label: 'Blocked',
                barColor: _redBlock,
                barHeights: const <double>[4, 7, 14, 9, 12, 8, 21],
                onTap: () => setState(() => _currentTab = AdSinkDnsTab.logs),
              ),
            ),
          ],
        ),
        const SizedBox(height: 10),
        _buildClickable(
          key: const Key('mob_kpi_block_rate_card'),
          onTap: () => setState(() => _currentTab = AdSinkDnsTab.filters),
          child: Container(
            padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 14),
            decoration: BoxDecoration(
              color: _bgCard,
              borderRadius: BorderRadius.circular(16),
              border: Border.all(color: _borderSubtle),
            ),
            child: Row(
              mainAxisAlignment: MainAxisAlignment.spaceBetween,
              children: <Widget>[
                Expanded(
                  child: Row(
                    children: <Widget>[
                      Container(
                        width: 34,
                        height: 34,
                        decoration: BoxDecoration(
                          color: _greenMain.withValues(alpha: 0.16),
                          borderRadius: BorderRadius.circular(10),
                        ),
                        child: const Icon(
                          Icons.shield_outlined,
                          color: _greenMain,
                          size: 18,
                        ),
                      ),
                      const SizedBox(width: 12),
                      Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: <Widget>[
                            Text(
                              'Block Rate',
                              overflow: TextOverflow.ellipsis,
                              style: TextStyle(fontSize: 12, color: _textSub),
                            ),
                            Text(
                              _blockRateText,
                              overflow: TextOverflow.ellipsis,
                              style: TextStyle(
                                fontSize: 21,
                                fontWeight: FontWeight.w700,
                                color: _textMain,
                              ),
                            ),
                          ],
                        ),
                      ),
                    ],
                  ),
                ),
                const SizedBox(width: 8),
                Flexible(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.end,
                    children: <Widget>[
                      Text(
                        'Filter Rules',
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(fontSize: 12, color: _textSub),
                      ),
                      const SizedBox(height: 2),
                      Text(
                        '$_formattedActiveRulesCount Active',
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(
                          color: _greenMain,
                          fontWeight: FontWeight.w700,
                          fontSize: 15,
                        ),
                      ),
                    ],
                  ),
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 10),
        Row(
          children: <Widget>[
            Expanded(
              child: _buildMobileBottomStatCard(
                icon: Icons.bolt_rounded,
                accentColor: const Color(0xFF06B6D4),
                value: '${_avgLatencyMs.toStringAsFixed(1)} ms',
                label: 'Avg Latency',
                gradientColors: const <Color>[
                  Color(0xFF0891B2),
                  Color(0xFF22D3EE),
                ],
                onTap: null,
              ),
            ),
            const SizedBox(width: 10),
            Expanded(
              child: _buildMobileBottomStatCard(
                icon: Icons.grid_view_rounded,
                accentColor: _purpleStat,
                value: 'On-Demand',
                label: 'Config Sync',
                gradientColors: const <Color>[
                  Color(0xFF7C3AED),
                  Color(0xFFC084FC),
                ],
                onTap: () => setState(() => _currentTab = AdSinkDnsTab.sync),
              ),
            ),
          ],
        ),
      ],
    );
  }

  Widget _buildSatelliteChip({
    required Key key,
    required String label,
    required Color dotColor,
    required IconData icon,
    required VoidCallback onTap,
  }) {
    return _buildClickable(
      key: key,
      behavior: HitTestBehavior.opaque,
      onTap: onTap,
      child: Container(
        padding: const EdgeInsets.fromLTRB(7, 6, 11, 6),
        decoration: BoxDecoration(
          color: _isDark ? const Color(0xFF171B21) : Colors.white,
          borderRadius: BorderRadius.circular(999),
          border: Border.all(color: _borderSubtle),
          boxShadow: const <BoxShadow>[
            BoxShadow(
              color: Color(0x59000000),
              blurRadius: 12,
              offset: Offset(0, 4),
            ),
          ],
        ),
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: <Widget>[
            Container(
              width: 22,
              height: 22,
              decoration: BoxDecoration(
                color: dotColor,
                shape: BoxShape.circle,
              ),
              child: Icon(icon, size: 12, color: Colors.white),
            ),
            const SizedBox(width: 7),
            Text(
              label,
              style: TextStyle(
                fontSize: 11.5,
                fontWeight: FontWeight.w600,
                color: _textMain,
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildMobileKpiHistogramCard({
    required Key key,
    required IconData icon,
    required Color iconColor,
    required String value,
    required String label,
    required Color barColor,
    required List<double> barHeights,
    required VoidCallback onTap,
  }) {
    return _buildClickable(
      key: key,
      behavior: HitTestBehavior.opaque,
      onTap: onTap,
      child: Container(
        padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 13),
        decoration: BoxDecoration(
          color: _bgCard,
          borderRadius: BorderRadius.circular(16),
          border: Border.all(color: _borderSubtle),
        ),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            Row(
              mainAxisAlignment: MainAxisAlignment.spaceBetween,
              children: <Widget>[
                Icon(icon, color: iconColor, size: 18),
                Icon(Icons.chevron_right_rounded, color: _textSub, size: 16),
              ],
            ),
            const SizedBox(height: 10),
            Row(
              mainAxisAlignment: MainAxisAlignment.spaceBetween,
              crossAxisAlignment: CrossAxisAlignment.end,
              children: <Widget>[
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Text(
                        value,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: 22,
                          fontWeight: FontWeight.w700,
                          color: _textMain,
                        ),
                      ),
                      const SizedBox(height: 3),
                      Text(
                        label,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(fontSize: 12, color: _textSub),
                      ),
                    ],
                  ),
                ),
                const SizedBox(width: 4),
                SizedBox(
                  height: 26,
                  child: Row(
                    crossAxisAlignment: CrossAxisAlignment.end,
                    children: barHeights
                        .map(
                          (h) => Container(
                            width: 3,
                            height: h,
                            margin: const EdgeInsets.only(left: 3),
                            decoration: BoxDecoration(
                              color: barColor,
                              borderRadius: BorderRadius.circular(2),
                            ),
                          ),
                        )
                        .toList(),
                  ),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildMobileBottomStatCard({
    required IconData icon,
    required Color accentColor,
    required String value,
    required String label,
    required List<Color> gradientColors,
    required VoidCallback? onTap,
  }) {
    return _buildClickable(
      onTap: onTap,
      child: Container(
        padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 13),
        decoration: BoxDecoration(
          color: _bgCard,
          borderRadius: BorderRadius.circular(16),
          border: Border.all(color: _borderSubtle),
        ),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            Row(
              children: <Widget>[
                Container(
                  width: 32,
                  height: 32,
                  decoration: BoxDecoration(
                    shape: BoxShape.circle,
                    border: Border.all(color: accentColor, width: 1.5),
                  ),
                  child: Icon(icon, size: 15, color: accentColor),
                ),
                const SizedBox(width: 10),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Text(
                        value,
                        style: TextStyle(
                          fontSize: 16,
                          fontWeight: FontWeight.w700,
                          color: _textMain,
                        ),
                      ),
                      Text(
                        label,
                        style: TextStyle(fontSize: 12, color: _textSub),
                      ),
                    ],
                  ),
                ),
              ],
            ),
            const SizedBox(height: 12),
            Container(
              height: 3,
              decoration: BoxDecoration(
                borderRadius: BorderRadius.circular(3),
                gradient: LinearGradient(colors: gradientColors),
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildMobileLogsTab() {
    final logs = _filteredLogs;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Row(
          mainAxisAlignment: MainAxisAlignment.spaceBetween,
          children: <Widget>[
            Expanded(
              child: Text(
                'DNS Query Logs',
                overflow: TextOverflow.ellipsis,
                style: TextStyle(
                  fontSize: 18.5,
                  fontWeight: FontWeight.w700,
                  color: _textMain,
                ),
              ),
            ),
            const SizedBox(width: 8),
            _buildActionButton(
              key: const Key('mob_test_block_btn'),
              label: 'Test Block',
              primary: true,
              onTap: _simulateDnsBlock,
            ),
          ],
        ),
        const SizedBox(height: 10),
        _buildLogFilterPills(),
        const SizedBox(height: 10),
        for (final entry in logs) _buildMobileLogCard(entry),
      ],
    );
  }

  Widget _buildLogFilterPills() {
    return Wrap(
      spacing: 8,
      runSpacing: 6,
      children: <Widget>[
        _buildFilterChipButton(
          key: const Key('log_filter_all'),
          label: 'All (${_recentLogs.length})',
          selected: _logFilter == LogFilterMode.all,
          onTap: () => setState(() => _logFilter = LogFilterMode.all),
        ),
        _buildFilterChipButton(
          key: const Key('log_filter_blocked'),
          label:
              'Blocked (${_recentLogs.where((l) => l.blocked).length})',
          selected: _logFilter == LogFilterMode.blocked,
          onTap: () => setState(() => _logFilter = LogFilterMode.blocked),
        ),
        _buildFilterChipButton(
          key: const Key('log_filter_allowed'),
          label:
              'Allowed (${_recentLogs.where((l) => !l.blocked).length})',
          selected: _logFilter == LogFilterMode.allowed,
          onTap: () => setState(() => _logFilter = LogFilterMode.allowed),
        ),
      ],
    );
  }

  Widget _buildFilterChipButton({
    required Key key,
    required String label,
    required bool selected,
    required VoidCallback onTap,
  }) {
    return _buildClickable(
      key: key,
      behavior: HitTestBehavior.opaque,
      onTap: onTap,
      child: Container(
        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
        decoration: BoxDecoration(
          color: selected
              ? _greenMain.withValues(alpha: 0.16)
              : _bgCard,
          borderRadius: BorderRadius.circular(6),
          border: Border.all(
            color: selected ? _greenMain : _borderSubtle,
          ),
        ),
        child: Text(
          label,
          style: TextStyle(
            fontSize: 11.5,
            fontWeight: FontWeight.w600,
            color: selected ? _greenMain : _textSub,
          ),
        ),
      ),
    );
  }

  Widget _buildMobileLogCard(RecentDnsQueryDto entry) {
    return Container(
      margin: const EdgeInsets.only(bottom: 9),
      padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
      decoration: BoxDecoration(
        color: _bgCard,
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: _borderSubtle),
      ),
      child: Row(
        mainAxisAlignment: MainAxisAlignment.spaceBetween,
        children: <Widget>[
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(
                  entry.domain,
                  style: TextStyle(
                    fontSize: 13.5,
                    fontWeight: FontWeight.w600,
                    color: _textMain,
                  ),
                ),
                const SizedBox(height: 2),
                Text(
                  '${entry.timestampHms} · ${entry.qtype} · ${entry.latencyMs} ms · ${entry.resolvedIp}',
                  style: TextStyle(fontSize: 11.5, color: _textSub),
                ),
                const SizedBox(height: 5),
                Container(
                  padding:
                      const EdgeInsets.symmetric(horizontal: 7, vertical: 2),
                  decoration: BoxDecoration(
                    color: _isDark
                        ? const Color(0xFF22262E)
                        : const Color(0xFFE2E8F0),
                    borderRadius: BorderRadius.circular(5),
                  ),
                  child: Text(
                    entry.ruleTag,
                    style: TextStyle(
                      fontSize: 10.5,
                      fontFamily: 'Consolas',
                      color: _textSub,
                    ),
                  ),
                ),
              ],
            ),
          ),
          Text(
            entry.blocked ? 'Blocked' : 'Allowed',
            style: TextStyle(
              fontSize: 11.5,
              fontWeight: FontWeight.w700,
              color: entry.blocked ? _redBlock : _greenMain,
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildMobileFiltersTab() {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Row(
          mainAxisAlignment: MainAxisAlignment.spaceBetween,
          children: <Widget>[
            Expanded(
              child: Text(
                'Filter Setup',
                overflow: TextOverflow.ellipsis,
                style: TextStyle(
                  fontSize: 18.5,
                  fontWeight: FontWeight.w700,
                  color: _textMain,
                ),
              ),
            ),
            const SizedBox(width: 8),
            const Flexible(
              child: Text(
                'Synced by Ref ID',
                overflow: TextOverflow.ellipsis,
                style: TextStyle(
                  fontSize: 11.5,
                  color: _greenMain,
                  fontWeight: FontWeight.w600,
                ),
              ),
            ),
          ],
        ),
        const SizedBox(height: 12),
        Container(
          margin: const EdgeInsets.only(bottom: 10),
          padding: const EdgeInsets.all(12),
          decoration: BoxDecoration(
            color: _bgCard,
            borderRadius: BorderRadius.circular(14),
            border: Border.all(color: _borderSubtle),
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Text(
                'Add Custom Filter List URL or Domain Rule',
                style: TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w700,
                  color: _textMain,
                ),
              ),
              const SizedBox(height: 8),
              Row(
                children: <Widget>[
                  Expanded(
                    child: _buildMonoTextField(
                      key: const Key('custom_filter_input'),
                      controller: _customFilterInputController,
                      hintText: 'https://.../hosts.txt or ads.domain.com',
                    ),
                  ),
                  const SizedBox(width: 6),
                  _buildActionButton(
                    key: const Key('add_custom_filter_btn'),
                    label: '+ Add',
                    primary: true,
                    onTap: () => _addCustomFilterOrRule(
                      _customFilterInputController.text,
                    ),
                  ),
                ],
              ),
            ],
          ),
        ),
        for (final entry in _filterCatalog) _buildCatalogRowCard(entry),
        for (int i = 0; i < _customFilterUrls.length; i++)
          _buildCustomUrlRowCard(i + 1, _customFilterUrls[i]),
        for (final dom in _customDomains) _buildCustomDomainRowCard(dom),
      ],
    );
  }

  Widget _buildCatalogRowCard(FilterCatalogEntryDto entry) {
    final desc = _catalogDescriptions[entry.id] ?? '${entry.rulesCount} rules';
    return Container(
      margin: const EdgeInsets.only(bottom: 9),
      padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
      decoration: BoxDecoration(
        color: _bgCard,
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: _borderSubtle),
      ),
      child: Row(
        children: <Widget>[
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Wrap(
                  spacing: 4,
                  runSpacing: 4,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: <Widget>[
                    _buildRefBadge('REF #${entry.id}'),
                    Text(
                      entry.name,
                      style: TextStyle(
                        fontSize: 13.5,
                        fontWeight: FontWeight.w600,
                        color: _textMain,
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 3),
                Text(
                  desc,
                  style: TextStyle(fontSize: 11.5, color: _textSub),
                ),
                if (!entry.url.startsWith('builtin://')) ...<Widget>[
                  const SizedBox(height: 4),
                  Container(
                    padding:
                        const EdgeInsets.symmetric(horizontal: 7, vertical: 2),
                    decoration: BoxDecoration(
                      color: _isDark
                          ? const Color(0xFF22262E)
                          : const Color(0xFFE2E8F0),
                      borderRadius: BorderRadius.circular(5),
                    ),
                    child: Text(
                      entry.url,
                      style: TextStyle(
                        fontSize: 10.5,
                        fontFamily: 'Consolas',
                        color: _textSub,
                      ),
                    ),
                  ),
                ],
              ],
            ),
          ),
          const SizedBox(width: 10),
          _buildPillToggle(
            key: Key('toggle_ref_${entry.id}'),
            value: entry.enabled,
            onChanged: (val) => _toggleCatalogFilter(entry.id, val),
          ),
        ],
      ),
    );
  }

  Widget _buildCustomUrlRowCard(int index, CustomFilterUrlDto item) {
    return Container(
      margin: const EdgeInsets.only(bottom: 9),
      padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
      decoration: BoxDecoration(
        color: _bgCard,
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: _borderSubtle),
      ),
      child: Row(
        children: <Widget>[
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Wrap(
                  spacing: 4,
                  runSpacing: 4,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: <Widget>[
                    _buildRefBadge('CUSTOM #$index'),
                    Text(
                      'Custom Filter List',
                      style: TextStyle(
                        fontSize: 13.5,
                        fontWeight: FontWeight.w600,
                        color: _textMain,
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 3),
                Text(
                  'Custom URL synced across devices · Auto-fetched on target Wi-Fi',
                  style: TextStyle(fontSize: 11.5, color: _textSub),
                ),
                const SizedBox(height: 4),
                Text(
                  item.url,
                  style: TextStyle(
                    fontSize: 11,
                    fontFamily: 'Consolas',
                    color: _textSub,
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(width: 10),
          _buildPillToggle(
            key: Key('toggle_custom_url_${item.url}'),
            value: item.enabled,
            onChanged: (val) => _toggleCustomUrl(item.url, val),
          ),
        ],
      ),
    );
  }

  Widget _buildCustomDomainRowCard(CustomDomainRuleDto rule) {
    return Container(
      margin: const EdgeInsets.only(bottom: 9),
      padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
      decoration: BoxDecoration(
        color: _bgCard,
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: _borderSubtle),
      ),
      child: Row(
        children: <Widget>[
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Wrap(
                  spacing: 4,
                  runSpacing: 4,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: <Widget>[
                    _buildRefBadge('RULE'),
                    Text(
                      rule.domain,
                      style: TextStyle(
                        fontSize: 13.5,
                        fontWeight: FontWeight.w600,
                        color: _textMain,
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 3),
                Text(
                  '0.0.0.0 (Custom Block)',
                  style: TextStyle(
                    fontSize: 11,
                    fontFamily: 'Consolas',
                    color: _textSub,
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(width: 10),
          _buildPillToggle(
            key: Key('toggle_custom_domain_${rule.domain}'),
            value: rule.enabled,
            onChanged: (val) => _toggleCustomDomain(rule.domain, val),
          ),
        ],
      ),
    );
  }

  Widget _buildNearbyDevicesCard({required Key sendKey, required Key scanKey}) {
    if (_isUserRole) {
      return const SizedBox.shrink();
    }
    return Container(
      key: const Key('lan_nearby_panel'),
      margin: const EdgeInsets.only(bottom: 10),
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: _bgCard,
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: _borderSubtle),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Wrap(
            alignment: WrapAlignment.spaceBetween,
            crossAxisAlignment: WrapCrossAlignment.center,
            spacing: 8,
            runSpacing: 8,
            children: <Widget>[
              Text(
                'Devices on Same Wi-Fi',
                overflow: TextOverflow.ellipsis,
                style: TextStyle(
                  fontSize: 13.5,
                  fontWeight: FontWeight.w700,
                  color: _textMain,
                ),
              ),
              IgnorePointer(
                ignoring: !_lanSyncEnabled,
                child: Opacity(
                  opacity: _lanSyncEnabled ? 1.0 : 0.45,
                  child: Wrap(
                    crossAxisAlignment: WrapCrossAlignment.center,
                    spacing: 8,
                    runSpacing: 6,
                    children: <Widget>[
                      Text(
                        'Auto-detect',
                        style: TextStyle(fontSize: 11, color: _textSub),
                      ),
                      _buildPillToggle(
                        key: const Key('auto_detect_peers_switch'),
                        value: _autoDetectLanPeers,
                        onChanged: (val) {
                          setState(() => _autoDetectLanPeers = val);
                          if (val) {
                            unawaited(_refreshLanPeers());
                            _startLanPeerEventLoop();
                          }
                        },
                      ),
                      _buildActionButton(
                        key: scanKey,
                        label: 'Scan',
                        primary: false,
                        onTap: _manualScanLanPeers,
                      ),
                    ],
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 8),
          if (!_lanSyncEnabled)
            Text(
              'Enable Wi-Fi Sync above to discover devices on your network.',
              style: TextStyle(fontSize: 11.5, color: _textSub),
            )
          else if (_lanPeers.isEmpty)
            Text(
              _autoDetectLanPeers
                  ? 'Listening for AdSinkDNS devices on Wi-Fi...'
                  : 'No other AdSinkDNS device found on this Wi-Fi yet. Tap Scan.',
              style: TextStyle(fontSize: 11.5, color: _textSub),
            )
          else
            for (final peer in _lanPeers)
              Container(
                margin: const EdgeInsets.only(top: 6),
                padding: const EdgeInsets.symmetric(
                  horizontal: 10,
                  vertical: 8,
                ),
                decoration: BoxDecoration(
                  color: _bgInput,
                  borderRadius: BorderRadius.circular(10),
                  border: Border.all(color: _borderSubtle),
                ),
                child: Row(
                  children: <Widget>[
                    const Icon(Icons.devices, color: _greenMain, size: 18),
                    const SizedBox(width: 10),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          Text(
                            peer.devName,
                            overflow: TextOverflow.ellipsis,
                            style: TextStyle(
                              fontSize: 12.5,
                              fontWeight: FontWeight.w600,
                              color: _textMain,
                            ),
                          ),
                          Text(
                            () {
                              final syncedAt = _peerLastSyncAtUnix[peer.devId] ??
                                  _peerLastSyncAtUnix[peer.devName] ??
                                  (_lastSyncPeerName == peer.devName
                                      ? _lastSyncAtUnix
                                      : null);
                              return syncedAt != null
                                  ? '${peer.ip} · Synced ${_formatTimeHHMMSS(syncedAt)}'
                                  : peer.ip;
                            }(),
                            style: TextStyle(
                              fontSize: 11,
                              fontFamily: 'Consolas',
                              color: _textSub,
                            ),
                          ),
                        ],
                      ),
                    ),
                    _buildActionButton(
                      key: sendKey,
                      label: _isSendingLanSync ? 'Syncing...' : 'Push Sync',
                      primary: true,
                      onTap: _isSendingLanSync
                          ? null
                          : () => _sendToActiveLanPeer(peer),
                    ),
                    const SizedBox(width: 6),
                    InkWell(
                      key: Key('remove_lan_peer_btn_${peer.devId}'),
                      mouseCursor: WidgetStateMouseCursor.clickable,
                      borderRadius: BorderRadius.circular(8),
                      onTap: () => _confirmRemoveLanPeer(peer),
                      child: Container(
                        padding: const EdgeInsets.all(7),
                        decoration: BoxDecoration(
                          color: const Color(0xFFF87171).withValues(alpha: 0.14),
                          borderRadius: BorderRadius.circular(8),
                          border: Border.all(
                            color: const Color(0xFFF87171).withValues(alpha: 0.35),
                          ),
                        ),
                        child: const Icon(
                          Icons.close_rounded,
                          size: 16,
                          color: Color(0xFFF87171),
                        ),
                      ),
                    ),
                  ],
                ),
              ),
        ],
      ),
    );
  }

  Widget _buildManualOfflineSyncTile() {
    return Container(
      margin: const EdgeInsets.only(bottom: 10),
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: _bgCard,
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: _borderSubtle),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          _buildClickable(
            key: const Key('manual_offline_sync_tile'),
            behavior: HitTestBehavior.opaque,
            onTap: () => setState(() => _showManualSyncCode = !_showManualSyncCode),
            child: Row(
              children: <Widget>[
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Text(
                        'Manual',
                        style: TextStyle(
                          fontSize: 13,
                          fontWeight: FontWeight.w600,
                          color: _textMain,
                        ),
                      ),
                      Text(
                        _isPairedUser
                            ? 'Only signed codes from your paired Admin ($_lastSyncPeerName) are accepted'
                            : (_isUserRole
                                ? 'Paste a signed Admin sync code without Wi-Fi'
                                : 'Copy a signed PS1 sync code without Wi-Fi'),
                        style: TextStyle(fontSize: 11, color: _textSub),
                      ),
                    ],
                  ),
                ),
                Icon(
                  _showManualSyncCode
                      ? Icons.keyboard_arrow_up
                      : Icons.keyboard_arrow_down,
                  color: _textSub,
                ),
              ],
            ),
          ),
          if (_showManualSyncCode) ...<Widget>[
            const SizedBox(height: 10),
            _buildOfflineSyncCodeCard(),
          ],
        ],
      ),
    );
  }

  Widget _buildMobileSyncTab() {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Text(
          'Config Sync',
          style: TextStyle(
            fontSize: 18.5,
            fontWeight: FontWeight.w700,
            color: _textMain,
          ),
        ),
        const SizedBox(height: 12),
        _buildSyncStatusMetadataCard(),
        _buildNearbyDevicesCard(
          sendKey: const Key('lan_send_to_pc_btn'),
          scanKey: const Key('lan_scan_wifi_btn'),
        ),
        Container(
          margin: const EdgeInsets.only(bottom: 10),
          padding: const EdgeInsets.all(14),
          decoration: BoxDecoration(
            color: _bgCard,
            borderRadius: BorderRadius.circular(14),
            border: Border.all(color: _borderSubtle),
          ),
          child: Row(
            children: <Widget>[
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Text(
                      () {
                        final hasSynced = _isUserRole &&
                            ((_lastSyncPeerName != null &&
                                    _lastSyncPeerName!.isNotEmpty) ||
                                _lastSyncAtUnix != null);
                        if (hasSynced) {
                          final adminLabel = (_lastSyncPeerName != null &&
                                  _lastSyncPeerName!.isNotEmpty)
                              ? _lastSyncPeerName!
                              : 'Admin';
                          return 'Connected to $adminLabel';
                        }
                        return _isUserRole
                            ? 'Scan Admin QR Code'
                            : 'Scan PC QR Code';
                      }(),
                      style: TextStyle(
                        fontSize: 13.5,
                        fontWeight: FontWeight.w600,
                        color: _textMain,
                      ),
                    ),
                    const SizedBox(height: 2),
                    Text(
                      (_isUserRole &&
                              ((_lastSyncPeerName != null &&
                                      _lastSyncPeerName!.isNotEmpty) ||
                                  _lastSyncAtUnix != null))
                          ? 'Connection active · Last sync ${_formatLastSyncDate(_lastSyncAtUnix)}'
                          : 'Import signed rules directly using your camera',
                      style: TextStyle(fontSize: 11.5, color: _textSub),
                    ),
                  ],
                ),
              ),
              const SizedBox(width: 10),
              _buildActionButton(
                key: const Key('mob_qr_scanner_box'),
                label: (_isUserRole &&
                        ((_lastSyncPeerName != null &&
                                _lastSyncPeerName!.isNotEmpty) ||
                            _lastSyncAtUnix != null))
                    ? 'Re-scan'
                    : 'Scan QR',
                primary: !_isUserRole ? false : true,
                onTap: _triggerPhoneQrScanner,
              ),
            ],
          ),
        ),
        _buildManualOfflineSyncTile(),
      ],
    );
  }

  Widget _buildOfflineSyncCodeCard() {
    return Container(
      margin: const EdgeInsets.only(bottom: 10),
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: _bgCard,
        borderRadius: BorderRadius.circular(16),
        border: Border.all(color: _borderSubtle),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Text(
            _isUserRole ? 'Paste Admin Sync Code' : 'Manual Sync Code',
            style: TextStyle(
              fontSize: 13.5,
              fontWeight: FontWeight.w600,
              color: _textMain,
            ),
          ),
          const SizedBox(height: 4),
          Text(
            _isPairedUser
                ? 'Only signed sync codes from your paired Admin ($_lastSyncPeerName) are accepted'
                : (_isUserRole
                    ? 'Paste the signed code or link provided by your Admin'
                    : 'Compact BLAKE3-authenticated sync code for filter lists and options'),
            style: TextStyle(fontSize: 11.5, color: _textSub),
          ),
          const SizedBox(height: 8),
          LayoutBuilder(
            builder: (BuildContext context, BoxConstraints constraints) {
              final copyBtn = _buildActionButton(
                key: const Key('copy_sync_code_btn'),
                label: 'Copy',
                primary: true,
                onTap: () {
                  Clipboard.setData(
                    ClipboardData(text: _syncCodeController.text),
                  );
                  _showStatusBanner('Copied signed PS1 sync code to clipboard');
                },
              );
              final pasteBtn = _buildActionButton(
                key: const Key('paste_sync_code_btn'),
                label: 'Connect',
                primary: true,
                onTap: () =>
                    _inspectAndStageSyncCode(_pasteSyncCodeController.text),
              );

              if (_isUserRole) {
                final pasteField = _buildMonoTextField(
                  key: const Key('offline_sync_code_input'),
                  controller: _pasteSyncCodeController,
                  hintText: 'Paste Admin PS1:... code',
                );
                return Row(
                  children: <Widget>[
                    Expanded(child: pasteField),
                    const SizedBox(width: 6),
                    pasteBtn,
                  ],
                );
              }

              final exportField = _buildMonoTextField(
                key: const Key('offline_sync_code_input'),
                controller: _syncCodeController,
                hintText: 'PS1:...',
                readOnly: true,
              );

              return Row(
                children: <Widget>[
                  Expanded(child: exportField),
                  const SizedBox(width: 6),
                  copyBtn,
                ],
              );
            },
          ),
        ],
      ),
    );
  }

  Widget _buildMobileSettingsTab() {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Text(
          'Settings',
          style: TextStyle(
            fontSize: 18.5,
            fontWeight: FontWeight.w700,
            color: _textMain,
          ),
        ),
        const SizedBox(height: 12),
        _buildClickable(
          key: const Key('setting_theme_card'),
          onTap: _toggleTheme,
          child: Container(
            margin: const EdgeInsets.only(bottom: 9),
            padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
            decoration: BoxDecoration(
              color: _bgCard,
              borderRadius: BorderRadius.circular(14),
              border: Border.all(color: _borderSubtle),
            ),
            child: Row(
              mainAxisAlignment: MainAxisAlignment.spaceBetween,
              children: <Widget>[
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Text(
                        'App Theme',
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: 13.5,
                          fontWeight: FontWeight.w600,
                          color: _textMain,
                        ),
                      ),
                      const SizedBox(height: 2),
                      Text(
                        'Dark OLED or Light Day theme',
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(fontSize: 11.5, color: _textSub),
                      ),
                    ],
                  ),
                ),
                const SizedBox(width: 8),
                Text(
                  _isDark ? 'Dark' : 'Light',
                  key: const Key('theme_mode_label'),
                  style: const TextStyle(
                    color: _greenMain,
                    fontSize: 12,
                    fontWeight: FontWeight.w700,
                  ),
                ),
              ],
            ),
          ),
        ),
        _buildSettingToggleCard(
          toggleKey: const Key('setting_kill_switch_toggle'),
          title: 'Network Kill-Switch',
          subtitle: 'Block outbound traffic if DNS tunnel drops',
          value: _killSwitchArmed,
          onChanged: (_) => _toggleKillSwitch(),
        ),
        _buildSettingToggleCard(
          toggleKey: const Key('setting_screen_off_toggle'),
          title: 'Screen-Off Cutoff',
          subtitle: 'Disable sync listener immediately when screen locks',
          value: _screenOffCutoff,
          onChanged: (_) => _toggleScreenOffCutoff(),
        ),
        _buildSettingToggleCard(
          toggleKey: const Key('setting_safesearch_toggle'),
          title: 'Strict SafeSearch DNS',
          subtitle: 'Enforce SafeSearch VIPs on search engines',
          value: _safeSearchEnabled,
          onChanged: (_) => _toggleSafeSearch(),
        ),
        _buildSettingToggleCard(
          toggleKey: const Key('setting_extended_safesearch_toggle'),
          title: 'Extended SafeSearch (Apps & Platforms)',
          subtitle:
              'Also enforce restricted mode on apps/platforms (e.g. YouTube)',
          value: _extendedSafeSearchEnabled,
          onChanged: (_) => _toggleExtendedSafeSearch(),
        ),
        if (_isAndroid)
          _buildSettingToggleCard(
            toggleKey: const Key('setting_android_notifications_toggle'),
            title: 'Notifications',
            subtitle:
                'Show live VPN status notification (interruption alerts remain active)',
            value: _androidNotificationsEnabled,
            onChanged: (_) => _toggleAndroidNotifications(),
          ),
        if (_isAndroid &&
            !_androidNotificationsEnabled &&
            !_alwaysOnVpnEnabled &&
            !_batteryUnrestricted)
          Padding(
            padding: const EdgeInsets.only(bottom: 9),
            child: Container(
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: _bgCard,
                borderRadius: BorderRadius.circular(10),
                border: Border.all(color: _borderSubtle),
              ),
              child: Text(
                'Tip: When status notification is off, enable Unrestricted Battery or Always-on VPN below so Android does not stop the shield in the background.',
                style: TextStyle(fontSize: 11.5, color: _textSub),
              ),
            ),
          ),
        if (Platform.isWindows || Platform.isMacOS)
          _buildSettingToggleCard(
            toggleKey: const Key('setting_open_in_background_toggle'),
            title: 'Open in Background (System Tray)',
            subtitle: 'Keep DNS server alive in tray when closing window',
            value: _openInBackground,
            onChanged: (_) => _toggleOpenInBackground(),
          ),
        _buildSettingToggleCard(
          toggleKey: const Key('setting_launch_at_startup_toggle'),
          title: _isAndroid ? 'Start on Boot' : 'Launch at Startup',
          subtitle: _isAndroid
              ? 'Start DNS VPN shield automatically on reboot without opening UI'
              : 'Launch automatically on login and restore active/inactive settings',
          value: _launchAtStartup,
          onChanged: (_) => _toggleLaunchAtStartup(),
        ),
        if (_isAndroid) _buildAndroidKeepAliveCard(),
        _buildDeviceNameCard(),
        _buildRoleSelectorCard(),
        Padding(
          padding: const EdgeInsets.only(bottom: 9),
          child: SizedBox(
            width: double.infinity,
            child: _buildActionButton(
              key: const Key('setting_reset_app_btn'),
              label: 'Reset App',
              primary: false,
              onTap: _confirmResetApp,
            ),
          ),
        ),
        _buildSupportCard(),
        const SizedBox(height: 8),
        _buildDiagnosticsPanel(),
      ],
    );
  }

  Widget _buildDeviceNameCard() {
    return Container(
      margin: const EdgeInsets.only(bottom: 9),
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: _bgCard,
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: _borderSubtle),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Text(
            'Your Name / Device Name',
            style: TextStyle(
              fontSize: 13.5,
              fontWeight: FontWeight.w600,
              color: _textMain,
            ),
          ),
          const SizedBox(height: 2),
          Text(
            'Used to identify your device to the Admin and on Wi-Fi',
            style: TextStyle(fontSize: 11.5, color: _textSub),
          ),
          const SizedBox(height: 10),
          Row(
            children: <Widget>[
              Expanded(
                child: TextField(
                  key: const Key('setting_device_name_input'),
                  controller: _deviceNameController,
                  style: TextStyle(fontSize: 13, color: _textMain),
                  decoration: InputDecoration(
                    hintText: 'e.g. Gilles-PC or Leo-Phone',
                    hintStyle: TextStyle(fontSize: 12, color: _textSub),
                    filled: true,
                    fillColor: _bgInput,
                    contentPadding: const EdgeInsets.symmetric(
                      horizontal: 12,
                      vertical: 10,
                    ),
                    border: OutlineInputBorder(
                      borderRadius: BorderRadius.circular(8),
                      borderSide: BorderSide(color: _borderSubtle),
                    ),
                    enabledBorder: OutlineInputBorder(
                      borderRadius: BorderRadius.circular(8),
                      borderSide: BorderSide(color: _borderSubtle),
                    ),
                  ),
                ),
              ),
              const SizedBox(width: 8),
              _buildActionButton(
                key: const Key('setting_device_name_save_btn'),
                label: 'Save',
                primary: true,
                onTap: () => _saveDeviceName(_deviceNameController.text),
              ),
            ],
          ),
        ],
      ),
    );
  }

  Widget _buildSettingToggleCard({
    required Key toggleKey,
    required String title,
    required String subtitle,
    required bool value,
    required ValueChanged<bool> onChanged,
  }) {
    return Container(
      margin: const EdgeInsets.only(bottom: 9),
      padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
      decoration: BoxDecoration(
        color: _bgCard,
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: _borderSubtle),
      ),
      child: Row(
        children: <Widget>[
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(
                  title,
                  style: TextStyle(
                    fontSize: 13.5,
                    fontWeight: FontWeight.w600,
                    color: _textMain,
                  ),
                ),
                const SizedBox(height: 2),
                Text(
                  subtitle,
                  style: TextStyle(fontSize: 11.5, color: _textSub),
                ),
              ],
            ),
          ),
          const SizedBox(width: 10),
          _buildPillToggle(
            key: toggleKey,
            value: value,
            onChanged: onChanged,
          ),
        ],
      ),
    );
  }

  Widget _buildDiagnosticsPanel() {
    return Container(
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: _bgCard,
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: _borderSubtle),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Text(
            'Engine & Security Diagnostics',
            style: TextStyle(
              fontSize: 13,
              fontWeight: FontWeight.w700,
              color: _textMain,
            ),
          ),
          const SizedBox(height: 10),
          _buildDiagRow('Local Listen Address', _dnsListenAddr, _greenMain),
          const SizedBox(height: 6),
          _buildDiagRow(
            'Background LAN Broadcast',
            _lanSyncEnabled
                ? 'Active (On-Demand Session)'
                : 'Disabled (Zero network noise)',
            _lanSyncEnabled ? _greenMain : _textSub,
          ),
          const SizedBox(height: 6),
          _buildDiagRow(
            'Anti-Quishing Guard',
            'Strict URI & RFC 1918 Filter',
            _textMain,
          ),
        ],
      ),
    );
  }

  Widget _buildDiagRow(String label, String value, Color valueColor) {
    return Row(
      mainAxisAlignment: MainAxisAlignment.spaceBetween,
      children: <Widget>[
        Expanded(
          child: Text(
            label,
            overflow: TextOverflow.ellipsis,
            style: TextStyle(fontSize: 12, color: _textSub),
          ),
        ),
        const SizedBox(width: 8),
        Flexible(
          child: Text(
            value,
            textAlign: TextAlign.right,
            overflow: TextOverflow.ellipsis,
            style: TextStyle(
              fontSize: 12,
              fontFamily: 'Consolas',
              fontWeight: FontWeight.w600,
              color: valueColor,
            ),
          ),
        ),
      ],
    );
  }

  Widget _buildMobileFloatingPillBar() {
    return Container(
      key: const Key('mobile_bottom_pill_bar'),
      height: 58,
      padding: const EdgeInsets.symmetric(horizontal: 8),
      decoration: BoxDecoration(
        color: _isDark
            ? const Color(0xF5181C22)
            : const Color(0xF5FFFFFF),
        borderRadius: BorderRadius.circular(999),
        border: Border.all(color: _borderSubtle),
        boxShadow: const <BoxShadow>[
          BoxShadow(
            color: Color(0xA6000000),
            blurRadius: 30,
            offset: Offset(0, 10),
          ),
        ],
      ),
      child: Row(
        mainAxisAlignment: MainAxisAlignment.spaceAround,
        children: <Widget>[
          _buildMobilePillNavItem(
            key: const Key('nav_mob_home'),
            tab: AdSinkDnsTab.home,
            icon: Icons.home_outlined,
            tooltip: 'Shield Home',
          ),
          _buildMobilePillNavItem(
            key: const Key('nav_mob_logs'),
            tab: AdSinkDnsTab.logs,
            icon: Icons.bar_chart_rounded,
            tooltip: 'DNS Query Logs',
          ),
          _buildMobilePillNavItem(
            key: const Key('nav_mob_filters'),
            tab: AdSinkDnsTab.filters,
            icon: Icons.layers_outlined,
            tooltip: 'Filter Lists',
          ),
          _buildMobilePillNavItem(
            key: const Key('nav_mob_sync'),
            tab: AdSinkDnsTab.sync,
            icon: Icons.qr_code_scanner_rounded,
            tooltip: 'Config Sync',
          ),
          _buildMobilePillNavItem(
            key: const Key('nav_mob_settings'),
            tab: AdSinkDnsTab.settings,
            icon: Icons.settings_outlined,
            tooltip: 'Settings',
          ),
        ],
      ),
    );
  }

  Widget _buildMobilePillNavItem({
    required Key key,
    required AdSinkDnsTab tab,
    required IconData icon,
    required String tooltip,
  }) {
    final active = _currentTab == tab;
    return _buildClickable(
      key: key,
      onTap: () => _selectTab(tab),
      child: Tooltip(
        message: tooltip,
        child: Container(
          width: 56,
          height: 42,
          decoration: BoxDecoration(
            color: active
                ? _greenMain.withValues(alpha: 0.18)
                : Colors.transparent,
            borderRadius: BorderRadius.circular(999),
            border: active
                ? Border.all(color: _greenMain.withValues(alpha: 0.45))
                : null,
          ),
          child: Icon(
            icon,
            size: 21,
            color: active ? _greenMain : const Color(0xFF9CA3AF),
          ),
        ),
      ),
    );
  }

  // ===========================================================================
  // 2. WINDOWS DESKTOP VIEW (>= 720px) — COLLAPSIBLE SIDEBAR + 5 NATIVE TABS
  // ===========================================================================
  Widget _buildDesktopLayout(BuildContext context) {
    return Column(
      children: <Widget>[
        _buildDesktopTitleBar(),
        Expanded(
          child: Row(
            children: <Widget>[
              _buildDesktopCollapsibleSidebar(),
              Expanded(
                child: Padding(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 18,
                    vertical: 14,
                  ),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: <Widget>[
                      _buildDesktopStatusStrip(),
                      if (_statusBannerMessage != null) ...<Widget>[
                        const SizedBox(height: 10),
                        _buildStatusNotificationBanner(),
                      ],
                      const SizedBox(height: 14),
                      Expanded(child: _buildDesktopTabBody()),
                    ],
                  ),
                ),
              ),
            ],
          ),
        ),
      ],
    );
  }

  Widget _buildDesktopTitleBar() {
    return Container(
      height: 36,
      padding: const EdgeInsets.symmetric(horizontal: 14),
      decoration: BoxDecoration(
        color: _isDark ? const Color(0xFF090B0D) : const Color(0xFFE2E8F0),
        border: Border(bottom: BorderSide(color: _borderSubtle)),
      ),
      child: Row(
        mainAxisAlignment: MainAxisAlignment.spaceBetween,
        children: <Widget>[
          Expanded(
            child: Row(
              children: <Widget>[
                const Icon(Icons.shield_outlined, color: _greenMain, size: 16),
                const SizedBox(width: 8),
                Flexible(
                  child: Text(
                    'AdSinkDNS — Personal DNS Server & Filter Console',
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      fontSize: 12,
                      fontWeight: FontWeight.w600,
                      color: _textMain,
                    ),
                  ),
                ),
              ],
            ),
          ),
          Text(
            'v$_appVersion',
            style: TextStyle(
              fontSize: 11.5,
              fontFamily: 'Consolas',
              color: _textSub,
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildDesktopCollapsibleSidebar() {
    final width = _sidebarCollapsed ? 64.0 : 226.0;
    return Container(
      key: const Key('desktop_sidebar'),
      width: width,
      padding: EdgeInsets.symmetric(
        horizontal: _sidebarCollapsed ? 8 : 10,
        vertical: 12,
      ),
      decoration: BoxDecoration(
        color: _bgSidebar,
        border: Border(right: BorderSide(color: _borderSubtle)),
      ),
      child: Column(
        mainAxisAlignment: MainAxisAlignment.spaceBetween,
        children: <Widget>[
          Column(
            children: <Widget>[
              _buildDesktopNavButton(
                key: const Key('nav_pc_dashboard'),
                tab: AdSinkDnsTab.home,
                icon: Icons.home_outlined,
                label: 'DNS Console',
              ),
              const SizedBox(height: 5),
              _buildDesktopNavButton(
                key: const Key('nav_pc_logs'),
                tab: AdSinkDnsTab.logs,
                icon: Icons.bar_chart_rounded,
                label: 'Query Logs',
              ),
              const SizedBox(height: 5),
              _buildDesktopNavButton(
                key: const Key('nav_pc_filters'),
                tab: AdSinkDnsTab.filters,
                icon: Icons.layers_outlined,
                label: 'Filter Lists',
              ),
              const SizedBox(height: 5),
              _buildDesktopNavButton(
                key: const Key('nav_pc_sync'),
                tab: AdSinkDnsTab.sync,
                icon: Icons.qr_code_scanner_rounded,
                label: 'Config Sync',
              ),
              const SizedBox(height: 5),
              _buildDesktopNavButton(
                key: const Key('nav_pc_settings'),
                tab: AdSinkDnsTab.settings,
                icon: Icons.settings_outlined,
                label: 'Settings',
              ),
            ],
          ),
          Container(
            padding: const EdgeInsets.only(top: 10),
            decoration: BoxDecoration(
              border: Border(top: BorderSide(color: _borderSubtle)),
            ),
            child: Row(
              mainAxisAlignment: _sidebarCollapsed
                  ? MainAxisAlignment.center
                  : MainAxisAlignment.spaceBetween,
              children: <Widget>[
                if (!_sidebarCollapsed)
                  Flexible(
                    child: Text(
                      'RFC 1918 · Ed25519',
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(fontSize: 11, color: _textSub),
                    ),
                  ),
                _buildClickable(
                  key: const Key('sidebar_collapse_btn'),
                  onTap: () =>
                      setState(() => _sidebarCollapsed = !_sidebarCollapsed),
                  child: Tooltip(
                    message: 'Hide / Show Sidebar Labels',
                    child: Container(
                      width: 32,
                      height: 32,
                      decoration: BoxDecoration(
                        color: _isDark
                            ? const Color(0xFF14181F)
                            : const Color(0xFFE2E8F0),
                        borderRadius: BorderRadius.circular(7),
                        border: Border.all(color: _borderSubtle),
                      ),
                      child: Icon(
                        _sidebarCollapsed
                            ? Icons.keyboard_double_arrow_right_rounded
                            : Icons.keyboard_double_arrow_left_rounded,
                        size: 16,
                        color: _textMain,
                      ),
                    ),
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildDesktopNavButton({
    required Key key,
    required AdSinkDnsTab tab,
    required IconData icon,
    required String label,
  }) {
    final active = _currentTab == tab;
    return _buildClickable(
      key: key,
      onTap: () => _selectTab(tab),
      child: Tooltip(
        message: label,
        child: Container(
          padding: EdgeInsets.symmetric(
            horizontal: _sidebarCollapsed ? 0 : 12,
            vertical: 10,
          ),
          decoration: BoxDecoration(
            color: active
                ? _greenMain.withValues(alpha: 0.14)
                : Colors.transparent,
            borderRadius: BorderRadius.circular(8),
            border: Border.all(
              color: active
                  ? _greenMain.withValues(alpha: 0.38)
                  : Colors.transparent,
            ),
          ),
          child: Row(
            mainAxisAlignment: _sidebarCollapsed
                ? MainAxisAlignment.center
                : MainAxisAlignment.start,
            children: <Widget>[
              Icon(
                icon,
                size: 18,
                color: active ? _greenMain : const Color(0xFF9CA3AF),
              ),
              if (!_sidebarCollapsed) ...<Widget>[
                const SizedBox(width: 11),
                Flexible(
                  child: Text(
                    label,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      fontSize: 13,
                      fontWeight: FontWeight.w600,
                      color: active ? _greenMain : const Color(0xFF9CA3AF),
                    ),
                  ),
                ),
              ],
            ],
          ),
        ),
      ),
    );
  }

  Widget _buildDesktopStatusStrip() {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 10),
      decoration: BoxDecoration(
        color: _bgDesktopPanel,
        borderRadius: BorderRadius.circular(9),
        border: Border.all(color: _borderSubtle),
      ),
      child: LayoutBuilder(
        builder: (BuildContext context, BoxConstraints constraints) {
          final statusSummary = Row(
            children: <Widget>[
              _buildClickable(
                key: const Key('pc_mini_hex_toggle'),
                onTap: _toggleShield,
                child: SizedBox(
                  width: 36,
                  height: 36,
                  child: CustomPaint(
                    painter: HexagonalShieldPainter(
                      active: _shieldActive,
                      compact: true,
                    ),
                  ),
                ),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Text(
                      _shieldActive
                          ? 'Local DNS Server is running'
                          : 'Local DNS Server is stopped',
                      key: const Key('pc_status_text'),
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        fontSize: 13.5,
                        fontWeight: FontWeight.w700,
                        color: _shieldActive ? _greenMain : _textSub,
                      ),
                    ),
                    Text(
                      'Listening on $_dnsListenAddr (UDP/TCP) · '
                      '$_activeListsCount Filter Lists Active ($_formattedActiveRulesCount rules)',
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        fontSize: 11.5,
                        fontFamily: 'Consolas',
                        color: _textSub,
                      ),
                    ),
                  ],
                ),
              ),
            ],
          );

          final actionButtons = Wrap(
            spacing: 8,
            runSpacing: 6,
            alignment: constraints.maxWidth < 660
                ? WrapAlignment.start
                : WrapAlignment.end,
            children: <Widget>[
              _buildActionButton(
                key: const Key('pc_system_dns_btn'),
                label: _systemDnsRouted
                    ? 'Restore Windows DNS'
                    : 'Enable System DNS (127.0.0.1)',
                primary: !_systemDnsRouted,
                danger: _systemDnsRouted,
                onTap: _toggleWindowsSystemDns,
              ),
              _buildActionButton(
                key: const Key('pc_test_dns_block_btn'),
                label: 'Test DNS Block',
                primary: false,
                onTap: _simulateDnsBlock,
              ),
              _buildActionButton(
                key: const Key('pc_toggle_server_btn'),
                label: _shieldActive ? 'Stop Server' : 'Start Server',
                primary: !_shieldActive,
                danger: _shieldActive,
                onTap: _toggleShield,
              ),
            ],
          );

          if (constraints.maxWidth < 660) {
            return Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: <Widget>[
                statusSummary,
                const SizedBox(height: 10),
                actionButtons,
              ],
            );
          }

          return Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: <Widget>[
              Expanded(child: statusSummary),
              const SizedBox(width: 12),
              Flexible(child: actionButtons),
            ],
          );
        },
      ),
    );
  }

  Widget _buildDesktopTabBody() {
    switch (_currentTab) {
      case AdSinkDnsTab.home:
        return _buildDesktopDashboardTab();
      case AdSinkDnsTab.logs:
        return _buildDesktopLogsTab();
      case AdSinkDnsTab.filters:
        return _buildDesktopFiltersTab();
      case AdSinkDnsTab.sync:
        return _buildDesktopSyncTab();
      case AdSinkDnsTab.settings:
        return _buildDesktopSettingsTab();
    }
  }

  Widget _buildDesktopDashboardTab() {
    return Column(
      children: <Widget>[
        Row(
          children: <Widget>[
            Expanded(
              child: _buildDesktopKpiCard(
                '$_totalQueries',
                'Total Queries',
                _textMain,
              ),
            ),
            const SizedBox(width: 12),
            Expanded(
              child: _buildDesktopKpiCard(
                '$_blockedQueries',
                'Blocked',
                _redBlock,
              ),
            ),
            const SizedBox(width: 12),
            Expanded(
              child: _buildDesktopKpiCard(
                _blockRateText,
                'Block Rate',
                _blueStat,
              ),
            ),
            const SizedBox(width: 12),
            Expanded(
              child: _buildDesktopKpiCard(
                _formattedActiveRulesCount,
                'Filter Rules',
                _amberStat,
              ),
            ),
            const SizedBox(width: 12),
            Expanded(
              child: _buildDesktopKpiCard(
                _uptimeText,
                'Uptime',
                _greenMain,
              ),
            ),
          ],
        ),
        const SizedBox(height: 14),
        Expanded(
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              Expanded(
                flex: 15,
                child: Container(
                  decoration: BoxDecoration(
                    color: _bgDesktopPanel,
                    borderRadius: BorderRadius.circular(9),
                    border: Border.all(color: _borderSubtle),
                  ),
                  child: Column(
                    children: <Widget>[
                      _buildDesktopPanelHeader(
                        title: 'Live DNS Query Log',
                        trailing: Text(
                          'Real-Time · RFC 1035',
                          style: TextStyle(fontSize: 11, color: _textSub),
                        ),
                      ),
                      Expanded(
                        child: ListView.builder(
                          itemCount: _recentLogs.length,
                          itemBuilder: (BuildContext context, int index) {
                            return _buildDesktopLogTableRow(_recentLogs[index]);
                          },
                        ),
                      ),
                    ],
                  ),
                ),
              ),
              const SizedBox(width: 14),
              Expanded(
                flex: 10,
                child: Column(
                  children: <Widget>[
                    Expanded(
                      child: Container(
                        decoration: BoxDecoration(
                          color: _bgDesktopPanel,
                          borderRadius: BorderRadius.circular(9),
                          border: Border.all(color: _borderSubtle),
                        ),
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: <Widget>[
                            _buildDesktopPanelHeader(
                              title: 'Custom DNS Rules',
                              trailing: _buildActionButton(
                                key: const Key('pc_manage_filter_lists_btn'),
                                label: 'Manage Filter Lists',
                                primary: false,
                                onTap: () => setState(
                                  () => _currentTab = AdSinkDnsTab.filters,
                                ),
                              ),
                            ),
                            Expanded(
                              child: ListView(
                                padding: const EdgeInsets.all(12),
                                children: <Widget>[
                                  LayoutBuilder(
                                    builder: (
                                      BuildContext context,
                                      BoxConstraints constraints,
                                    ) {
                                      final input = _buildMonoTextField(
                                        key: const Key('pc_custom_rule_input'),
                                        controller: _pcCustomRuleController,
                                        hintText: 'ads.example-tracker.com',
                                      );
                                      final blockBtn = _buildActionButton(
                                        key: const Key('pc_quick_block_btn'),
                                        label: '+ Block',
                                        primary: true,
                                        onTap: () => _addCustomFilterOrRule(
                                          _pcCustomRuleController.text,
                                        ),
                                      );
                                      if (constraints.maxWidth < 210) {
                                        return Column(
                                          crossAxisAlignment:
                                              CrossAxisAlignment.stretch,
                                          children: <Widget>[
                                            input,
                                            const SizedBox(height: 6),
                                            blockBtn,
                                          ],
                                        );
                                      }
                                      return Row(
                                        children: <Widget>[
                                          Expanded(child: input),
                                          const SizedBox(width: 8),
                                          blockBtn,
                                        ],
                                      );
                                    },
                                  ),
                                  const SizedBox(height: 12),
                                  ..._filterCatalog
                                      .where((c) => c.enabled)
                                      .map(
                                        (c) => Padding(
                                          padding:
                                              const EdgeInsets.only(bottom: 4),
                                          child: Text(
                                            '• REF #${c.id} ${c.name}',
                                            style: TextStyle(
                                              fontSize: 12,
                                              color: _textSub,
                                            ),
                                          ),
                                        ),
                                      ),
                                ],
                              ),
                            ),
                          ],
                        ),
                      ),
                    ),
                    const SizedBox(height: 14),
                    Container(
                      decoration: BoxDecoration(
                        color: _bgDesktopPanel,
                        borderRadius: BorderRadius.circular(9),
                        border: Border.all(color: _borderSubtle),
                      ),
                      child: Column(
                        children: <Widget>[
                          _buildDesktopPanelHeader(title: 'DNS Lookup'),
                          Padding(
                            padding: const EdgeInsets.all(12),
                            child: LayoutBuilder(
                              builder: (
                                BuildContext context,
                                BoxConstraints constraints,
                              ) {
                                final input = _buildMonoTextField(
                                  key: const Key('pc_dns_lookup_input'),
                                  controller: _dnsLookupController,
                                  hintText: 'doubleclick.net',
                                );
                                final lookupBtn = _buildActionButton(
                                  key: const Key('pc_dns_lookup_btn'),
                                  label: 'Lookup',
                                  primary: true,
                                  onTap: () => _simulateDnsBlock(
                                    customDomain: _dnsLookupController.text,
                                  ),
                                );
                                if (constraints.maxWidth < 210) {
                                  return Column(
                                    crossAxisAlignment:
                                        CrossAxisAlignment.stretch,
                                    children: <Widget>[
                                      input,
                                      const SizedBox(height: 6),
                                      lookupBtn,
                                    ],
                                  );
                                }
                                return Row(
                                  children: <Widget>[
                                    Expanded(child: input),
                                    const SizedBox(width: 8),
                                    lookupBtn,
                                  ],
                                );
                              },
                            ),
                          ),
                        ],
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ),
        ),
      ],
    );
  }

  Widget _buildDesktopKpiCard(String value, String label, Color valueColor) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
      decoration: BoxDecoration(
        color: _bgDesktopPanel,
        borderRadius: BorderRadius.circular(8),
        border: Border.all(color: _borderSubtle),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Text(
            value,
            style: TextStyle(
              fontSize: 22,
              fontWeight: FontWeight.w700,
              fontFamily: 'Consolas',
              color: valueColor,
            ),
          ),
          const SizedBox(height: 4),
          Text(
            label,
            style: TextStyle(fontSize: 11.5, color: _textSub),
          ),
        ],
      ),
    );
  }

  Widget _buildDesktopPanelHeader({
    required String title,
    Widget? trailing,
  }) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
      decoration: BoxDecoration(
        border: Border(bottom: BorderSide(color: _borderSubtle)),
      ),
      child: LayoutBuilder(
        builder: (BuildContext context, BoxConstraints constraints) {
          final titleText = Text(
            title,
            overflow: TextOverflow.ellipsis,
            style: TextStyle(
              fontSize: 12.5,
              fontWeight: FontWeight.w600,
              color: _textMain,
            ),
          );

          if (trailing != null && constraints.maxWidth < 280) {
            return Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: <Widget>[
                titleText,
                const SizedBox(height: 6),
                Align(
                  alignment: Alignment.centerLeft,
                  child: trailing,
                ),
              ],
            );
          }

          return Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: <Widget>[
              Expanded(child: titleText),
              if (trailing != null) ...<Widget>[
                const SizedBox(width: 8),
                Flexible(child: trailing),
              ],
            ],
          );
        },
      ),
    );
  }

  Widget _buildDesktopLogTableRow(RecentDnsQueryDto entry) {
    final verdictBadge = Container(
      width: 78,
      padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
      decoration: BoxDecoration(
        color: entry.blocked
            ? _redBlock.withValues(alpha: 0.16)
            : _greenMain.withValues(alpha: 0.14),
        borderRadius: BorderRadius.circular(4),
        border: Border.all(
          color: entry.blocked
              ? _redBlock.withValues(alpha: 0.35)
              : _greenMain.withValues(alpha: 0.35),
        ),
      ),
      child: Text(
        entry.blocked ? 'BLOCKED' : 'ALLOWED',
        textAlign: TextAlign.center,
        style: TextStyle(
          fontSize: 10.5,
          fontWeight: FontWeight.w700,
          fontFamily: 'Consolas',
          color: entry.blocked ? _redBlock : _greenMain,
        ),
      ),
    );

    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 7),
      decoration: BoxDecoration(
        border: Border(
          bottom: BorderSide(color: _borderSubtle.withValues(alpha: 0.4)),
        ),
      ),
      child: LayoutBuilder(
        builder: (BuildContext context, BoxConstraints constraints) {
          if (constraints.maxWidth < 360) {
            return Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Row(
                  children: <Widget>[
                    Expanded(
                      child: Text(
                        entry.domain,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: 12,
                          fontFamily: 'Consolas',
                          color: _textMain,
                        ),
                      ),
                    ),
                    const SizedBox(width: 8),
                    verdictBadge,
                  ],
                ),
                const SizedBox(height: 2),
                Text(
                  '${entry.timestampHms} · ${entry.qtype} · ${entry.latencyMs} ms',
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontSize: 11,
                    fontFamily: 'Consolas',
                    color: _textSub,
                  ),
                ),
              ],
            );
          }

          return Row(
            children: <Widget>[
              SizedBox(
                width: 74,
                child: Text(
                  entry.timestampHms,
                  style: TextStyle(
                    fontSize: 12,
                    fontFamily: 'Consolas',
                    color: _textSub,
                  ),
                ),
              ),
              SizedBox(
                width: 48,
                child: Text(
                  entry.qtype,
                  style: TextStyle(
                    fontSize: 12,
                    fontFamily: 'Consolas',
                    color: _textSub,
                  ),
                ),
              ),
              Expanded(
                child: Text(
                  entry.domain,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontSize: 12,
                    fontFamily: 'Consolas',
                    color: _textMain,
                  ),
                ),
              ),
              SizedBox(
                width: 64,
                child: Text(
                  '${entry.latencyMs} ms',
                  style: TextStyle(
                    fontSize: 12,
                    fontFamily: 'Consolas',
                    color: _textSub,
                  ),
                ),
              ),
              verdictBadge,
            ],
          );
        },
      ),
    );
  }

  Widget _buildDesktopLogsTab() {
    final logs = _filteredLogs;
    return Container(
      decoration: BoxDecoration(
        color: _bgDesktopPanel,
        borderRadius: BorderRadius.circular(9),
        border: Border.all(color: _borderSubtle),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          _buildDesktopPanelHeader(
            title: 'Full DNS Query Audit Log',
            trailing: _buildLogFilterPills(),
          ),
          Expanded(
            child: ListView.builder(
              padding: const EdgeInsets.all(14),
              itemCount: logs.length,
              itemBuilder: (BuildContext context, int index) {
                final l = logs[index];
                final verdict = l.blocked ? 'BLOCKED' : 'ALLOWED';
                return Padding(
                  padding: const EdgeInsets.only(bottom: 8),
                  child: Text(
                    '[${l.timestampHms}] $verdict ${l.qtype} ${l.domain} -> '
                    '${l.resolvedIp} (${l.ruleTag}, ${l.latencyMs}ms)',
                    style: TextStyle(
                      fontSize: 12.5,
                      fontFamily: 'Consolas',
                      color: l.blocked ? _textMain : _textSub,
                    ),
                  ),
                );
              },
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildDesktopFiltersTab() {
    return Row(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        Expanded(
          flex: 13,
          child: Container(
            decoration: BoxDecoration(
              color: _bgDesktopPanel,
              borderRadius: BorderRadius.circular(9),
              border: Border.all(color: _borderSubtle),
            ),
            child: Column(
              children: <Widget>[
                _buildDesktopPanelHeader(
                  title:
                      'Built-in & Installable Filter Lists (Synced by Reference ID)',
                ),
                Expanded(
                  child: ListView(
                    padding: const EdgeInsets.all(12),
                    children: _filterCatalog
                        .map(_buildCatalogRowCard)
                        .toList(),
                  ),
                ),
              ],
            ),
          ),
        ),
        const SizedBox(width: 14),
        Expanded(
          flex: 10,
          child: Container(
            decoration: BoxDecoration(
              color: _bgDesktopPanel,
              borderRadius: BorderRadius.circular(9),
              border: Border.all(color: _borderSubtle),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                _buildDesktopPanelHeader(
                  title: 'Custom Filter URLs & Custom Domain Rules (Synced)',
                ),
                Expanded(
                  child: ListView(
                    padding: const EdgeInsets.all(12),
                    children: <Widget>[
                      Text(
                        'Add a custom filter list URL (hosts/AdBlock format) or a specific domain. '
                        'Its reference URL or rule is included when syncing with your phone.',
                        style: TextStyle(fontSize: 12, color: _textSub),
                      ),
                      const SizedBox(height: 8),
                      LayoutBuilder(
                        builder: (
                          BuildContext context,
                          BoxConstraints constraints,
                        ) {
                          final input = _buildMonoTextField(
                            key: const Key('custom_filter_input'),
                            controller: _customFilterInputController,
                            hintText: 'https://adaway.org/hosts.txt',
                          );
                          final addBtn = _buildActionButton(
                            key: const Key('add_custom_filter_btn'),
                            label: '+ Add Filter',
                            primary: true,
                            onTap: () => _addCustomFilterOrRule(
                              _customFilterInputController.text,
                            ),
                          );
                          if (constraints.maxWidth < 210) {
                            return Column(
                              crossAxisAlignment: CrossAxisAlignment.stretch,
                              children: <Widget>[
                                input,
                                const SizedBox(height: 6),
                                addBtn,
                              ],
                            );
                          }
                          return Row(
                            children: <Widget>[
                              Expanded(child: input),
                              const SizedBox(width: 6),
                              addBtn,
                            ],
                          );
                        },
                      ),
                      const SizedBox(height: 12),
                      for (int i = 0; i < _customFilterUrls.length; i++)
                        _buildCustomUrlRowCard(i + 1, _customFilterUrls[i]),
                      for (final dom in _customDomains)
                        _buildCustomDomainRowCard(dom),
                    ],
                  ),
                ),
              ],
            ),
          ),
        ),
      ],
    );
  }

  Widget _buildDesktopSyncTab() {
    return Row(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        Expanded(
          child: Container(
            decoration: BoxDecoration(
              color: _bgDesktopPanel,
              borderRadius: BorderRadius.circular(9),
              border: Border.all(color: _borderSubtle),
            ),
            child: Column(
              children: <Widget>[
                _buildDesktopPanelHeader(
                  title: '1. Wi-Fi Sync & Device Status',
                ),
                Expanded(
                  child: SingleChildScrollView(
                    padding: const EdgeInsets.all(14),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: <Widget>[
                        _buildSyncStatusMetadataCard(),
                        _buildNearbyDevicesCard(
                          sendKey: const Key('pc_send_to_phone_btn'),
                          scanKey: const Key('pc_scan_wifi_btn'),
                        ),
                        _buildManualOfflineSyncTile(),
                      ],
                    ),
                  ),
                ),
              ],
            ),
          ),
        ),
        const SizedBox(width: 14),
        Expanded(
          child: Container(
            decoration: BoxDecoration(
              color: _bgDesktopPanel,
              borderRadius: BorderRadius.circular(9),
              border: Border.all(color: _borderSubtle),
            ),
            child: Column(
              children: <Widget>[
                _buildDesktopPanelHeader(
                  title: _isUserRole
                      ? '2. Managed by Admin'
                      : '2. Admin Pairing QR Code',
                ),
                Expanded(
                  child: Center(
                    child: SingleChildScrollView(
                      padding: const EdgeInsets.all(16),
                      child: _isUserRole
                          ? Text(
                              'This device is in User mode.\nWait for an Admin device on the same Wi-Fi to push updates, or paste an Admin code in Manual.',
                              textAlign: TextAlign.center,
                              style: TextStyle(
                                fontSize: 12.5,
                                color: _textSub,
                                height: 1.5,
                              ),
                            )
                          : Column(
                              mainAxisSize: MainAxisSize.min,
                              children: <Widget>[
                          if (!_pcQrCodeAuthorized) ...<Widget>[
                            Container(
                              key: const Key('pc_qr_guarded_box'),
                              padding: const EdgeInsets.all(20),
                              decoration: BoxDecoration(
                                color: _bgCard,
                                borderRadius: BorderRadius.circular(12),
                                border: Border.all(
                                  color: _greenMain.withValues(alpha: 0.35),
                                ),
                              ),
                              child: Column(
                                mainAxisSize: MainAxisSize.min,
                                children: <Widget>[
                                  const Icon(
                                    Icons.qr_code_2,
                                    color: _greenMain,
                                    size: 56,
                                  ),
                                  const SizedBox(height: 12),
                                  Text(
                                    'PC Pairing QR Code (Gated)',
                                    style: TextStyle(
                                      fontWeight: FontWeight.w700,
                                      fontSize: 14,
                                      color: _textMain,
                                    ),
                                  ),
                                  const SizedBox(height: 6),
                                  Text(
                                    'QR code is hidden to prevent shoulder-surfing and unauthorized sync.\nClick below to reveal the pairing code.',
                                    textAlign: TextAlign.center,
                                    style: TextStyle(
                                      fontSize: 11.5,
                                      color: _textSub,
                                      height: 1.4,
                                    ),
                                  ),
                                  const SizedBox(height: 14),
                                  _buildActionButton(
                                    key: const Key('show_pc_qr_btn'),
                                    label: 'Authorize & Reveal QR Code',
                                    primary: true,
                                    onTap: () {
                                      setState(() {
                                        _pcQrCodeAuthorized = true;
                                        _rebuildLocalSyncCode();
                                      });
                                    },
                                  ),
                                ],
                              ),
                            ),
                          ] else ...<Widget>[
                            Container(
                              key: const Key('pc_qr_display_box'),
                              width: 224,
                              height: 224,
                              padding: const EdgeInsets.all(16),
                              decoration: BoxDecoration(
                                color: Colors.white,
                                borderRadius: BorderRadius.circular(12),
                              ),
                              child: CustomPaint(
                                painter: QrMatrixPainter(
                                  matrixWidth: _qrMatrixWidth,
                                  modules: _qrMatrixModules,
                                ),
                              ),
                            ),
                            const SizedBox(height: 12),
                            Row(
                              mainAxisSize: MainAxisSize.min,
                              children: <Widget>[
                                _buildActionButton(
                                  key: const Key('refresh_pc_qr_btn'),
                                  label: 'Refresh QR',
                                  primary: false,
                                  onTap: () {
                                    setState(() {
                                      _rebuildLocalSyncCode();
                                    });
                                  },
                                ),
                                const SizedBox(width: 8),
                                _buildActionButton(
                                  key: const Key('hide_pc_qr_btn'),
                                  label: 'Hide / Lock QR Code',
                                  primary: false,
                                  onTap: () {
                                    setState(() {
                                      _pcQrCodeAuthorized = false;
                                    });
                                  },
                                ),
                              ],
                            ),
                            const SizedBox(height: 10),
                            Text(
                              'Always scan with your Phone:\n'
                              '• Works offline to copy PC settings & filter IDs to your Phone.\n'
                              '• Or tap "Send Mine to PC" on your phone after scanning to push your phone\'s config to this PC.',
                              textAlign: TextAlign.center,
                              style: TextStyle(
                                fontSize: 12,
                                color: _textSub,
                                height: 1.5,
                              ),
                            ),
                          ],
                        ],
                      ),
                    ),
                  ),
                ),
              ],
            ),
          ),
        ),
      ],
    );
  }

  Widget _buildDesktopSettingsTab() {
    return Row(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        Expanded(
          child: Container(
            decoration: BoxDecoration(
              color: _bgDesktopPanel,
              borderRadius: BorderRadius.circular(9),
              border: Border.all(color: _borderSubtle),
            ),
            child: Column(
              children: <Widget>[
                _buildDesktopPanelHeader(
                  title: 'Protection & Appearance Settings',
                ),
                Expanded(
                  child: ListView(
                    padding: const EdgeInsets.all(14),
                    children: <Widget>[
                      _buildClickable(
                        key: const Key('setting_theme_card'),
                        onTap: _toggleTheme,
                        child: Container(
                          margin: const EdgeInsets.only(bottom: 9),
                          padding: const EdgeInsets.symmetric(
                            horizontal: 14,
                            vertical: 12,
                          ),
                          decoration: BoxDecoration(
                            color: _bgCard,
                            borderRadius: BorderRadius.circular(8),
                            border: Border.all(color: _borderSubtle),
                          ),
                          child: Row(
                            mainAxisAlignment: MainAxisAlignment.spaceBetween,
                            children: <Widget>[
                              Expanded(
                                child: Column(
                                  crossAxisAlignment: CrossAxisAlignment.start,
                                  children: <Widget>[
                                    Text(
                                      'Theme Mode',
                                      overflow: TextOverflow.ellipsis,
                                      style: TextStyle(
                                        fontWeight: FontWeight.w600,
                                        color: _textMain,
                                      ),
                                    ),
                                    Text(
                                      'Dark OLED or Light Day theme',
                                      overflow: TextOverflow.ellipsis,
                                      style: TextStyle(
                                        fontSize: 11.5,
                                        color: _textSub,
                                      ),
                                    ),
                                  ],
                                ),
                              ),
                              const SizedBox(width: 8),
                              Text(
                                _isDark ? 'Dark' : 'Light',
                                key: const Key('theme_mode_label'),
                                style: const TextStyle(
                                  color: _greenMain,
                                  fontWeight: FontWeight.w700,
                                ),
                              ),
                            ],
                          ),
                        ),
                      ),
                      _buildSettingToggleCard(
                        toggleKey: const Key('setting_kill_switch_toggle'),
                        title: 'Network Kill-Switch',
                        subtitle:
                            'Block outbound queries if local DNS stops',
                        value: _killSwitchArmed,
                        onChanged: (_) => _toggleKillSwitch(),
                      ),
                      _buildSettingToggleCard(
                        toggleKey: const Key('setting_screen_off_toggle'),
                        title: 'Screen-Off Cutoff',
                        subtitle: 'Disable sync listener when idle',
                        value: _screenOffCutoff,
                        onChanged: (_) => _toggleScreenOffCutoff(),
                      ),
                      _buildSettingToggleCard(
                        toggleKey: const Key('setting_safesearch_toggle'),
                        title: 'Strict SafeSearch DNS',
                        subtitle:
                            'Force SafeSearch VIPs on search engines',
                        value: _safeSearchEnabled,
                        onChanged: (_) => _toggleSafeSearch(),
                      ),
                      _buildSettingToggleCard(
                        toggleKey:
                            const Key('setting_extended_safesearch_toggle'),
                        title: 'Extended SafeSearch (Apps & Platforms)',
                        subtitle:
                            'Also enforce restricted mode on apps/platforms (e.g. YouTube)',
                        value: _extendedSafeSearchEnabled,
                        onChanged: (_) => _toggleExtendedSafeSearch(),
                      ),
                      if (Platform.isWindows || Platform.isMacOS)
                        _buildSettingToggleCard(
                          toggleKey:
                              const Key('setting_open_in_background_toggle'),
                          title: 'Open in Background (System Tray)',
                          subtitle:
                              'Keep DNS server alive in tray when closing window',
                          value: _openInBackground,
                          onChanged: (_) => _toggleOpenInBackground(),
                        ),
                      _buildSettingToggleCard(
                        toggleKey:
                            const Key('setting_launch_at_startup_toggle'),
                        title: _isAndroid
                            ? 'Start on Boot'
                            : 'Launch at Startup',
                        subtitle: _isAndroid
                            ? 'Start DNS VPN shield automatically on reboot without opening UI'
                            : 'Launch automatically on login and restore active/inactive settings',
                        value: _launchAtStartup,
                        onChanged: (_) => _toggleLaunchAtStartup(),
                      ),
                      if (_isAndroid)
                        _buildSettingToggleCard(
                          toggleKey:
                              const Key('setting_android_notifications_toggle'),
                          title: 'Notifications',
                          subtitle:
                              'Show live VPN status notification (interruption alerts remain active)',
                          value: _androidNotificationsEnabled,
                          onChanged: (_) => _toggleAndroidNotifications(),
                        ),
                      _buildDeviceNameCard(),
        _buildRoleSelectorCard(),
                      Padding(
                        padding: const EdgeInsets.only(bottom: 9),
                        child: SizedBox(
                          width: double.infinity,
                          child: _buildActionButton(
                            key: const Key('setting_reset_app_btn'),
                            label: 'Reset App',
                            primary: false,
                            onTap: _confirmResetApp,
                          ),
                        ),
                      ),
                      _buildSupportCard(),
                    ],
                  ),
                ),
              ],
            ),
          ),
        ),
        const SizedBox(width: 14),
        Expanded(
          child: Container(
            decoration: BoxDecoration(
              color: _bgDesktopPanel,
              borderRadius: BorderRadius.circular(9),
              border: Border.all(color: _borderSubtle),
            ),
            child: Column(
              children: <Widget>[
                _buildDesktopPanelHeader(
                  title: 'Engine & Security Diagnostics',
                ),
                Padding(
                  padding: const EdgeInsets.all(14),
                  child: _buildDiagnosticsPanel(),
                ),
              ],
            ),
          ),
        ),
      ],
    );
  }

  // ===========================================================================
  // SHARED VECTOR UI COMPONENTS
  // ===========================================================================
  Widget _buildStatusNotificationBanner() {
    final msg = _statusBannerMessage;
    if (msg == null) return const SizedBox.shrink();
    final color = _statusBannerIsError ? _redBlock : _greenMain;
    return Container(
      key: const Key('status_notification_banner'),
      margin: const EdgeInsets.symmetric(horizontal: 16, vertical: 4),
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.14),
        borderRadius: BorderRadius.circular(8),
        border: Border.all(color: color.withValues(alpha: 0.45)),
      ),
      child: Row(
        children: <Widget>[
          Icon(
            _statusBannerIsError
                ? Icons.block_rounded
                : Icons.shield_outlined,
            size: 16,
            color: color,
          ),
          const SizedBox(width: 8),
          Expanded(
            child: Text(
              msg,
              style: TextStyle(
                fontSize: 12,
                fontWeight: FontWeight.w600,
                color: _textMain,
              ),
            ),
          ),
          _buildClickable(
            onTap: () => setState(() => _statusBannerMessage = null),
            child: Icon(Icons.close_rounded, size: 15, color: _textSub),
          ),
        ],
      ),
    );
  }

  Widget _buildRefBadge(String text) {
    return Container(
      margin: const EdgeInsets.only(right: 6),
      padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 2),
      decoration: BoxDecoration(
        color: _greenMain.withValues(alpha: 0.14),
        borderRadius: BorderRadius.circular(5),
        border: Border.all(color: _greenMain.withValues(alpha: 0.35)),
      ),
      child: Text(
        text,
        style: const TextStyle(
          fontSize: 10.5,
          fontFamily: 'Consolas',
          fontWeight: FontWeight.w700,
          color: _greenMain,
        ),
      ),
    );
  }

  Widget _buildPillToggle({
    required Key key,
    required bool value,
    required ValueChanged<bool> onChanged,
  }) {
    return _buildClickable(
      key: key,
      onTap: () => onChanged(!value),
      child: AnimatedContainer(
        duration: const Duration(milliseconds: 160),
        width: 42,
        height: 24,
        padding: const EdgeInsets.all(2),
        decoration: BoxDecoration(
          color: value
              ? _greenMain.withValues(alpha: 0.25)
              : const Color(0xFF2B3038),
          borderRadius: BorderRadius.circular(999),
          border: Border.all(
            color: value ? _greenMain : const Color(0x22FFFFFF),
          ),
        ),
        alignment: value ? Alignment.centerRight : Alignment.centerLeft,
        child: Container(
          width: 18,
          height: 18,
          decoration: BoxDecoration(
            shape: BoxShape.circle,
            color: value ? _greenMain : const Color(0xFF9CA3AF),
          ),
        ),
      ),
    );
  }

  Widget _buildMonoTextField({
    required Key key,
    required TextEditingController controller,
    required String hintText,
    bool readOnly = false,
  }) {
    return SizedBox(
      height: 36,
      child: TextField(
        key: key,
        controller: controller,
        readOnly: readOnly,
        style: TextStyle(
          fontSize: 12,
          fontFamily: 'Consolas',
          color: _textMain,
        ),
        decoration: InputDecoration(
          hintText: hintText,
          hintStyle: TextStyle(fontSize: 11.5, color: _textSub),
          filled: true,
          fillColor: _bgInput,
          contentPadding:
              const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
          enabledBorder: OutlineInputBorder(
            borderRadius: BorderRadius.circular(6),
            borderSide: BorderSide(color: _borderSubtle),
          ),
          focusedBorder: OutlineInputBorder(
            borderRadius: BorderRadius.circular(6),
            borderSide: const BorderSide(color: _greenMain),
          ),
        ),
      ),
    );
  }

  Widget _buildClickable({
    Key? key,
    HitTestBehavior? behavior,
    required VoidCallback? onTap,
    required Widget child,
  }) {
    return MouseRegion(
      cursor: onTap != null
          ? SystemMouseCursors.click
          : SystemMouseCursors.basic,
      child: GestureDetector(
        key: key,
        behavior: behavior ?? HitTestBehavior.opaque,
        onTap: onTap,
        child: child,
      ),
    );
  }

  Widget _buildActionButton({
    required Key key,
    required String label,
    required bool primary,
    bool danger = false,
    required VoidCallback? onTap,
  }) {
    final bgColor = danger
        ? (_isDark ? const Color(0xFF2B1619) : const Color(0xFFFEE2E2))
        : primary
            ? _greenMain
            : (_isDark ? const Color(0xFF1E242B) : const Color(0xFFE5E7EB));
    final borderColor = danger
        ? _redBlock.withValues(alpha: 0.28)
        : primary
            ? _greenMain
            : (_isDark ? const Color(0xFF2E3640) : const Color(0xFFCBD5E1));
    final textColor = danger
        ? (_isDark ? const Color(0xFFF87171) : const Color(0xFFDC2626))
        : primary
            ? const Color(0xFF0A0F0D)
            : _textMain;

    return _buildClickable(
      key: key,
      behavior: HitTestBehavior.opaque,
      onTap: onTap,
      child: Container(
        padding: const EdgeInsets.symmetric(horizontal: 13, vertical: 8),
        decoration: BoxDecoration(
          color: bgColor,
          borderRadius: BorderRadius.circular(7),
          border: Border.all(color: borderColor, width: 1),
        ),
        child: Text(
          label,
          textAlign: TextAlign.center,
          style: TextStyle(
            fontSize: 12,
            fontWeight: FontWeight.w600,
            color: textColor,
          ),
        ),
      ),
    );
  }
}

class HexagonalShieldPainter extends CustomPainter {
  const HexagonalShieldPainter({
    required this.active,
    this.compact = false,
  });

  final bool active;
  final bool compact;

  List<Offset> _hexVertices(double cx, double cy, double r) {
    return <Offset>[
      Offset(cx, cy - r),
      Offset(cx + r * 0.866, cy - r * 0.5),
      Offset(cx + r * 0.866, cy + r * 0.5),
      Offset(cx, cy + r),
      Offset(cx - r * 0.866, cy + r * 0.5),
      Offset(cx - r * 0.866, cy - r * 0.5),
    ];
  }

  Path _buildHexPath(double cx, double cy, double r) {
    final pts = _hexVertices(cx, cy, r);
    final path = Path()..moveTo(pts[0].dx, pts[0].dy);
    for (int i = 1; i < pts.length; i++) {
      path.lineTo(pts[i].dx, pts[i].dy);
    }
    path.close();
    return path;
  }

  void _drawDashedHex(
    Canvas canvas,
    double cx,
    double cy,
    double r,
    Paint paint,
    double dashLen,
    double gapLen,
  ) {
    final pts = _hexVertices(cx, cy, r);
    for (int i = 0; i < pts.length; i++) {
      final p1 = pts[i];
      final p2 = pts[(i + 1) % pts.length];
      final dx = p2.dx - p1.dx;
      final dy = p2.dy - p1.dy;
      final dist = (p2 - p1).distance;
      if (dist <= 0) continue;
      final ux = dx / dist;
      final uy = dy / dist;
      double d = 0.0;
      while (d < dist) {
        final end = (d + dashLen).clamp(0.0, dist);
        canvas.drawLine(
          Offset(p1.dx + ux * d, p1.dy + uy * d),
          Offset(p1.dx + ux * end, p1.dy + uy * end),
          paint,
        );
        d += dashLen + gapLen;
      }
    }
  }

  @override
  void paint(Canvas canvas, Size size) {
    final cx = size.width / 2;
    final cy = size.height / 2;
    final scale = size.width / 200.0;

    if (!compact) {
      final outerRingPaint = Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.6
        ..strokeCap = StrokeCap.round
        ..color = active
            ? const Color(0x3D28C752)
            : const Color(0x266E7681);
      final midRingPaint = Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.6
        ..strokeCap = StrokeCap.round
        ..color = active
            ? const Color(0x5C28C752)
            : const Color(0x386E7681);

      _drawDashedHex(canvas, cx, cy, 92 * scale, outerRingPaint, 5 * scale, 5 * scale);
      _drawDashedHex(canvas, cx, cy, 80 * scale, midRingPaint, 4 * scale, 4 * scale);
    }

    final mainHex = _buildHexPath(cx, cy, compact ? 82 * scale : 68 * scale);
    final fillPaint = Paint()
      ..style = PaintingStyle.fill
      ..shader = active
          ? const RadialGradient(
              colors: <Color>[
                Color(0xFF1B4326),
                Color(0xFF112617),
                Color(0xFF0D1711),
              ],
            ).createShader(
              Rect.fromCircle(center: Offset(cx, cy), radius: 75 * scale),
            )
          : null
      ..color = active ? const Color(0xFF14331D) : const Color(0xFF16191E);

    final strokePaint = Paint()
      ..style = PaintingStyle.stroke
      ..strokeJoin = StrokeJoin.round
      ..strokeWidth = compact ? 2.5 : 3.2
      ..color = active ? const Color(0xFF28C752) : const Color(0xFF484F58);

    canvas.drawPath(mainHex, fillPaint);
    canvas.drawPath(mainHex, strokePaint);

    // Draw pure-vector Power Icon inside the Hexagon (immune to missing font glyphs)
    final powerColor = active
        ? const Color(0xFF28C752)
        : const Color(0xFF6E7681);
    final powerPaint = Paint()
        ..style = PaintingStyle.stroke
        ..strokeCap = StrokeCap.round
        ..strokeWidth = compact ? 2.0 : 3.4 * scale
        ..color = powerColor;

    final arcRadius = (compact ? 32.0 : 19.5) * scale;
    final arcCenter = Offset(cx, cy + (compact ? 2.0 : 1.5) * scale);
    // 300-degree power arc starting from top-right (approx -60 deg) around bottom to top-left
    const startAngle = -1.04719755; // -60 degrees in radians
    const sweepAngle = 5.23598775; // 300 degrees in radians
    canvas.drawArc(
      Rect.fromCircle(center: arcCenter, radius: arcRadius),
      startAngle,
      sweepAngle,
      false,
      powerPaint,
    );
    // Vertical top stem of the power symbol
    canvas.drawLine(
      Offset(cx, arcCenter.dy - arcRadius - (compact ? 4.0 : 3.5) * scale),
      Offset(cx, arcCenter.dy - (compact ? 2.0 : 1.5) * scale),
      powerPaint,
    );
  }

  @override
  bool shouldRepaint(covariant HexagonalShieldPainter oldDelegate) {
    return oldDelegate.active != active || oldDelegate.compact != compact;
  }
}

class QrMatrixPainter extends CustomPainter {
  const QrMatrixPainter({
    required this.matrixWidth,
    required this.modules,
  });

  final int matrixWidth;
  final List<bool> modules;

  @override
  void paint(Canvas canvas, Size size) {
    final blackPaint = Paint()
      ..color = Colors.black
      ..isAntiAlias = false;
    final greenPaint = Paint()..color = const Color(0xFF15803D);

    if (matrixWidth > 0 && modules.length == matrixWidth * matrixWidth) {
      final cell = size.width / matrixWidth;
      for (int y = 0; y < matrixWidth; y++) {
        for (int x = 0; x < matrixWidth; x++) {
          if (modules[y * matrixWidth + x]) {
            canvas.drawRect(
              Rect.fromLTWH(x * cell, y * cell, cell + 0.5, cell + 0.5),
              blackPaint,
            );
          }
        }
      }
      return;
    }

    // Fallback 5x5 deterministic grid matching maquette_mobile_pc_v3.html
    const pattern = <List<int>>[
      <int>[1, 1, 0, 1, 1],
      <int>[1, 0, 1, 0, 1],
      <int>[0, 1, 2, 1, 0],
      <int>[1, 0, 1, 0, 1],
      <int>[1, 1, 0, 1, 1],
    ];
    final cell = size.width / 5.0;
    for (int y = 0; y < 5; y++) {
      for (int x = 0; x < 5; x++) {
        final v = pattern[y][x];
        if (v == 0) continue;
        canvas.drawRect(
          Rect.fromLTWH(
            x * cell + 1.5,
            y * cell + 1.5,
            cell - 3,
            cell - 3,
          ),
          v == 2 ? greenPaint : blackPaint,
        );
      }
    }
  }

  @override
  bool shouldRepaint(covariant QrMatrixPainter oldDelegate) {
    return oldDelegate.matrixWidth != matrixWidth ||
        oldDelegate.modules.length != modules.length ||
        !identical(oldDelegate.modules, modules);
  }
}

class _BuyMeACoffeeLogoPainter extends CustomPainter {
  const _BuyMeACoffeeLogoPainter();

  @override
  void paint(Canvas canvas, Size size) {
    final w = size.width;
    final h = size.height;
    final stroke = Paint()
      ..color = const Color(0xFF111827)
      ..style = PaintingStyle.stroke
      ..strokeWidth = w * 0.10
      ..strokeCap = StrokeCap.round
      ..strokeJoin = StrokeJoin.round;

    final cupPath = Path()
      ..moveTo(w * 0.22, h * 0.34)
      ..lineTo(w * 0.72, h * 0.34)
      ..lineTo(w * 0.65, h * 0.84)
      ..quadraticBezierTo(w * 0.63, h * 0.90, w * 0.56, h * 0.90)
      ..lineTo(w * 0.38, h * 0.90)
      ..quadraticBezierTo(w * 0.31, h * 0.90, w * 0.29, h * 0.84)
      ..close();

    final fill = Paint()
      ..color = const Color(0xFFFFDD00)
      ..style = PaintingStyle.fill;
    canvas.drawPath(cupPath, fill);
    canvas.drawPath(cupPath, stroke);

    // Handle
    final handle = Path()
      ..moveTo(w * 0.71, h * 0.43)
      ..quadraticBezierTo(w * 0.88, h * 0.43, w * 0.88, h * 0.56)
      ..quadraticBezierTo(w * 0.88, h * 0.68, w * 0.69, h * 0.68);
    canvas.drawPath(handle, stroke);

    // Lid / steam
    canvas.drawLine(
      Offset(w * 0.20, h * 0.28),
      Offset(w * 0.74, h * 0.28),
      stroke,
    );
    canvas.drawLine(
      Offset(w * 0.38, h * 0.14),
      Offset(w * 0.41, h * 0.21),
      stroke,
    );
    canvas.drawLine(
      Offset(w * 0.54, h * 0.12),
      Offset(w * 0.57, h * 0.21),
      stroke,
    );
  }

  @override
  bool shouldRepaint(covariant _BuyMeACoffeeLogoPainter oldDelegate) => false;
}

class _GitHubLogoPainter extends CustomPainter {
  const _GitHubLogoPainter({this.color = const Color(0xFFE5E7EB)});

  final Color color;

  @override
  void paint(Canvas canvas, Size size) {
    final w = size.width;
    final h = size.height;
    final paint = Paint()
      ..color = color
      ..style = PaintingStyle.fill;

    // Octocat-style silhouette (head + ears + shoulders)
    final path = Path()
      ..moveTo(w * 0.50, h * 0.08)
      ..cubicTo(w * 0.25, h * 0.08, w * 0.08, h * 0.26, w * 0.08, h * 0.50)
      ..cubicTo(w * 0.08, h * 0.69, w * 0.20, h * 0.85, w * 0.37, h * 0.90)
      ..cubicTo(w * 0.39, h * 0.91, w * 0.40, h * 0.89, w * 0.40, h * 0.87)
      ..lineTo(w * 0.40, h * 0.79)
      ..cubicTo(w * 0.28, h * 0.81, w * 0.25, h * 0.74, w * 0.25, h * 0.74)
      ..cubicTo(w * 0.23, h * 0.69, w * 0.20, h * 0.68, w * 0.20, h * 0.68)
      ..cubicTo(w * 0.16, h * 0.65, w * 0.21, h * 0.65, w * 0.21, h * 0.65)
      ..cubicTo(w * 0.25, h * 0.65, w * 0.27, h * 0.70, w * 0.27, h * 0.70)
      ..cubicTo(w * 0.31, h * 0.76, w * 0.37, h * 0.74, w * 0.40, h * 0.73)
      ..cubicTo(w * 0.40, h * 0.70, w * 0.42, h * 0.68, w * 0.43, h * 0.67)
      ..cubicTo(w * 0.33, h * 0.66, w * 0.24, h * 0.62, w * 0.24, h * 0.47)
      ..cubicTo(w * 0.24, h * 0.42, w * 0.26, h * 0.39, w * 0.28, h * 0.36)
      ..cubicTo(w * 0.27, h * 0.35, w * 0.26, h * 0.30, w * 0.28, h * 0.25)
      ..cubicTo(w * 0.28, h * 0.25, w * 0.32, h * 0.24, w * 0.40, h * 0.29)
      ..cubicTo(w * 0.43, h * 0.28, w * 0.47, h * 0.28, w * 0.50, h * 0.28)
      ..cubicTo(w * 0.53, h * 0.28, w * 0.57, h * 0.28, w * 0.60, h * 0.29)
      ..cubicTo(w * 0.68, h * 0.24, w * 0.72, h * 0.25, w * 0.72, h * 0.25)
      ..cubicTo(w * 0.74, h * 0.30, w * 0.73, h * 0.35, w * 0.72, h * 0.36)
      ..cubicTo(w * 0.74, h * 0.39, w * 0.76, h * 0.42, w * 0.76, h * 0.47)
      ..cubicTo(w * 0.76, h * 0.62, w * 0.67, h * 0.66, w * 0.57, h * 0.67)
      ..cubicTo(w * 0.59, h * 0.69, w * 0.60, h * 0.72, w * 0.60, h * 0.76)
      ..lineTo(w * 0.60, h * 0.87)
      ..cubicTo(w * 0.60, h * 0.89, w * 0.61, h * 0.91, w * 0.63, h * 0.90)
      ..cubicTo(w * 0.80, h * 0.85, w * 0.92, h * 0.69, w * 0.92, h * 0.50)
      ..cubicTo(w * 0.92, h * 0.26, w * 0.75, h * 0.08, w * 0.50, h * 0.08)
      ..close();

    canvas.drawPath(path, paint);
  }

  @override
  bool shouldRepaint(covariant _GitHubLogoPainter oldDelegate) =>
      oldDelegate.color != color;
}
