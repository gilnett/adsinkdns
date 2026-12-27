part of '../main.dart';

extension _DesktopTabsUI on _AdSinkDnsAppState {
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
          child: SingleChildScrollView(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: <Widget>[
                Container(
                  decoration: BoxDecoration(
                    color: _bgDesktopPanel,
                    borderRadius: BorderRadius.circular(9),
                    border: Border.all(color: _borderSubtle),
                  ),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      _buildDesktopPanelHeader(
                        title: 'Blacklist',
                      ),
                      Padding(
                        padding: const EdgeInsets.all(12),
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: <Widget>[
                            Text(
                              'Add a custom filter list URL (hosts/AdBlock format) or a specific domain to block. '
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
                                    crossAxisAlignment:
                                        CrossAxisAlignment.stretch,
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
                              _buildCustomUrlRowCard(
                                  i + 1, _customFilterUrls[i]),
                            for (final dom in _customDomains)
                              _buildCustomDomainRowCard(dom),
                          ],
                        ),
                      ),
                    ],
                  ),
                ),
                const SizedBox(height: 12),
                Container(
                  decoration: BoxDecoration(
                    color: _bgDesktopPanel,
                    borderRadius: BorderRadius.circular(9),
                    border: Border.all(color: _borderSubtle),
                  ),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      _buildDesktopPanelHeader(
                        title: 'Allowlist',
                      ),
                      Padding(
                        padding: const EdgeInsets.all(12),
                        child: _buildAllowlistContent(),
                      ),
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
                                      _updateState(() {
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
                                    _updateState(() {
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
                                    _updateState(() {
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
                      _buildReleaseUpdaterCard(),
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
}
