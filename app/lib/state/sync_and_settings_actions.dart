part of '../main.dart';

extension _SyncAndSettingsActions on _AdSinkDnsAppState {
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
        _updateState(() {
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
        _updateState(() {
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
      _updateState(() {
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
        _updateState(() {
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
    _updateState(() {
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
        _updateState(() {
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

    _updateState(() {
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
    _updateState(() {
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
    _updateState(() {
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
    _updateState(() {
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
    _updateState(() {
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
    _updateState(() {
      _extendedSafeSearchEnabled = next;
    });
    final eng = widget.engine;
    if (eng != null) {
      try {
        await eng.setExtendedSafesearchEnabled(enabled: next);
      } catch (_) {}
    }
  }

}
