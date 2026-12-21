part of '../main.dart';

extension _SyncAndSettingsTabsUI on _AdSinkDnsAppState {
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
                          _updateState(() => _autoDetectLanPeers = val);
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
              Builder(
                builder: (BuildContext context) {
                  final bool isOnline = peer.port > 0;
                  final syncedAt = _peerLastSyncAtUnix[peer.devId] ??
                      _peerLastSyncAtUnix[peer.devName] ??
                      (_lastSyncPeerName == peer.devName
                          ? _lastSyncAtUnix
                          : null);
                  final String subtitle = isOnline
                      ? (syncedAt != null
                          ? '${peer.ip} · Synced ${_formatTimeHHMMSS(syncedAt)}'
                          : peer.ip)
                      : (syncedAt != null
                          ? 'Offline · ${peer.ip} · Last synced ${_formatTimeHHMMSS(syncedAt)}'
                          : 'Offline · ${peer.ip}');
                  return Container(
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
                        Icon(
                          Icons.devices,
                          color: isOnline ? _greenMain : _textSub,
                          size: 18,
                        ),
                        const SizedBox(width: 10),
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: <Widget>[
                              Row(
                                children: <Widget>[
                                  Flexible(
                                    child: Text(
                                      peer.devName,
                                      overflow: TextOverflow.ellipsis,
                                      style: TextStyle(
                                        fontSize: 12.5,
                                        fontWeight: FontWeight.w600,
                                        color: isOnline ? _textMain : _textSub,
                                      ),
                                    ),
                                  ),
                                  if (!isOnline) ...<Widget>[
                                    const SizedBox(width: 6),
                                    Container(
                                      padding: const EdgeInsets.symmetric(
                                        horizontal: 6,
                                        vertical: 1.5,
                                      ),
                                      decoration: BoxDecoration(
                                        color: _borderSubtle.withValues(alpha: 0.45),
                                        borderRadius: BorderRadius.circular(6),
                                      ),
                                      child: Text(
                                        'Offline',
                                        style: TextStyle(
                                          fontSize: 10,
                                          fontWeight: FontWeight.w600,
                                          color: _textSub,
                                        ),
                                      ),
                                    ),
                                  ],
                                ],
                              ),
                              Text(
                                subtitle,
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
                          label: !isOnline
                              ? 'Offline'
                              : (_isSendingLanSync ? 'Syncing...' : 'Push Sync'),
                          primary: isOnline,
                          onTap: (!isOnline || _isSendingLanSync)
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
                  );
                },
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
            onTap: () => _updateState(() => _showManualSyncCode = !_showManualSyncCode),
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
                                : 'Copy a signed AD2 sync code without Wi-Fi'),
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
                  _showStatusBanner('Copied signed AD2 sync code to clipboard');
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
                  hintText: 'Paste Admin AD2:... code',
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
                hintText: 'AD2:...',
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
        _buildReleaseUpdaterCard(),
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
}
