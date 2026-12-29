part of '../main.dart';

extension _EngineActions on _AdSinkDnsAppState {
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
    _updateState(() {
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
        _updateState(() => _applyDashboardDto(dash));
      } catch (e) {
        if (!mounted) return;
        _showStatusBanner('Role change failed: $e', isError: true);
      }
    }
  }

  bool get _isPolicyLockedForCurrentUser =>
      _isAdminLocked ||
      (_isUserRole &&
          (_userLinkMode.toLowerCase() == 'managed' || _isPairedUser));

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
                  _updateState(() {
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
                  _updateState(() => _applyDashboardDto(dash));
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
    ).whenComplete(() {
      _elevPasswordController.clear();
      _elevCode2faController.clear();
      _elevApprovalJsonController.clear();
      _pendingElevRequestJson = '';
      _pendingElevEphemeralSk = '';
    });
  }

  Future<void> _saveDeviceName(String rawName) async {
    final trimmed = rawName.trim();
    if (trimmed.isEmpty) return;
    _updateState(() => _deviceName = trimmed);
    final eng = widget.engine;
    if (eng != null) {
      try {
        final dash = await eng.setDeviceName(name: trimmed);
        if (!mounted) return;
        _updateState(() => _applyDashboardDto(dash));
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
    _updateState(() {
      _onboardingCompleted = true;
      _onboardingStep = 0;
    });
    final eng = widget.engine;
    if (eng != null) {
      try {
        final dash = await eng.setOnboardingCompleted(completed: true);
        if (!mounted) return;
        _updateState(() => _applyDashboardDto(dash));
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
    _updateState(() {
      _statusBannerMessage = message;
      _statusBannerIsError = isError;
    });
  }

  Future<void> _toggleShield() async {
    final nextState = !_shieldActive;
    if (!nextState && _isPolicyLockedForCurrentUser) {
      _showStatusBanner(
        'DNS shield is locked by your paired Admin',
        isError: true,
      );
      return;
    }
    _updateState(() {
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
            _updateState(() {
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
        _updateState(() {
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
        _updateState(() {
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

    _updateState(() {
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
    if (_isPolicyLockedForCurrentUser) {
      _showStatusBanner(
        'Filter lists are managed by your paired Admin',
        isError: true,
      );
      return;
    }
    _updateState(() {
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
        _updateState(() {
          _applyDashboardDto(dash);
          _applyExportDto(exported);
        });
      } catch (_) {}
    }
  }

  Future<void> _addCustomFilterOrRule(String rawInput) async {
    if (_isPolicyLockedForCurrentUser) {
      _showStatusBanner(
        'Custom rules are managed by your paired Admin',
        isError: true,
      );
      return;
    }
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
        _updateState(() {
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

    _updateState(() {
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
    if (_isPolicyLockedForCurrentUser) {
      _showStatusBanner(
        'Custom filter URLs are managed by your paired Admin',
        isError: true,
      );
      return;
    }
    _updateState(() {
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
        _updateState(() {
          _applyDashboardDto(dash);
          _applyExportDto(exported);
        });
      } catch (_) {}
    }
  }

  Future<void> _toggleCustomDomain(String domain, bool enabled) async {
    if (_isPolicyLockedForCurrentUser) {
      _showStatusBanner(
        'Custom domain rules are managed by your paired Admin',
        isError: true,
      );
      return;
    }
    _updateState(() {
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
        _updateState(() {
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
    _updateState(() {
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
        _updateState(() {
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
          _updateState(() => _lanPeers = const <LanPeerDto>[]);
        }
      } catch (e) {
        if (mounted) {
          _updateState(() => _lanSyncEnabled = !next);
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
      _updateState(() {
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
      _updateState(() {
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
        _updateState(() {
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
    if (_isPolicyLockedForCurrentUser) {
      _showStatusBanner(
        'Reset App requires Admin authorization on managed devices',
        isError: true,
      );
      return;
    }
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
        _updateState(() {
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
    _updateState(() {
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
        _updateState(() {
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
    _updateState(() {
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
    _updateState(() => _isSendingLanSync = true);
    try {
      final res = await eng.sendConfigToLanPeer(
        peerIp: target.ip,
        peerPort: target.port,
        peerName: target.devName,
        peerId: target.devId,
      );
      final dash = await eng.getDashboardState();
      if (!mounted) return;
      _updateState(() {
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
      _updateState(() => _recordSyncActivity('Sync failed: ${target.devName}'));
      _showStatusBanner('Sync failed: $e');
    } finally {
      if (mounted) {
        _updateState(() => _isSendingLanSync = false);
      }
    }
  }

  Future<void> _toggleAutoSync() async {
    final next = !_autoSyncEnabled;
    _updateState(() => _autoSyncEnabled = next);
    final eng = widget.engine;
    if (eng != null) {
      try {
        final dash = await eng.setAutoSyncEnabled(enabled: next);
        if (!mounted) return;
        _updateState(() => _applyDashboardDto(dash));
        if (next) {
          await _triggerAutoSyncIfNeeded();
        }
      } catch (_) {}
    }
  }

  Future<void> _toggleOpenInBackground() async {
    final next = !_openInBackground;
    _updateState(() => _openInBackground = next);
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
        _updateState(() => _applyDashboardDto(dash));
      } catch (_) {}
    }
  }

  Future<void> _toggleLaunchAtStartup() async {
    final next = !_launchAtStartup;
    if (!next && _isPolicyLockedForCurrentUser) {
      _showStatusBanner(
        'Launch at startup is locked by your paired Admin',
        isError: true,
      );
      return;
    }
    _updateState(() => _launchAtStartup = next);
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
        _updateState(() => _applyDashboardDto(dash));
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
    _updateState(() => _androidNotificationsEnabled = next);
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
        _updateState(() => _applyDashboardDto(dash));
      } catch (_) {}
    }
  }

  String _formatLastSyncDate(int? unixSecs) {
    if (unixSecs == null || unixSecs <= 0) return 'Never';
    final dt = DateTime.fromMillisecondsSinceEpoch(unixSecs * 1000).toLocal();
    String two(int v) => v.toString().padLeft(2, '0');
    return '${dt.year}-${two(dt.month)}-${two(dt.day)} ${two(dt.hour)}:${two(dt.minute)}';
  }

}
