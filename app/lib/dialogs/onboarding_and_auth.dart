part of '../main.dart';

extension _OnboardingAndAuthUI on _AdSinkDnsAppState {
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
                    _updateState(() {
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
                    onTap: () => _updateState(() => _onboardingRole = 'user'),
                  ),
                  _buildOnboardingOptionCard(
                    optionKey: const Key('onboarding_role_admin_btn'),
                    selected: _onboardingRole == 'admin',
                    title: 'Admin',
                    subtitle:
                        'Create or join an Admin entity with encrypted credentials and 2FA.',
                    onTap: () => _updateState(() => _onboardingRole = 'admin'),
                  ),
                ] else if (isAdminRole && _onboardingStep == 1) ...<Widget>[
                  _buildOnboardingOptionCard(
                    optionKey: const Key('onboarding_admin_create_entity_btn'),
                    selected: _onboardingAdminSubMode == 'create',
                    title: 'Create an Entity',
                    subtitle:
                        'Set up a new encrypted Admin space (Email + Password)',
                    onTap: () =>
                        _updateState(() => _onboardingAdminSubMode = 'create'),
                  ),
                  _buildOnboardingOptionCard(
                    optionKey: const Key('onboarding_admin_join_entity_btn'),
                    selected: _onboardingAdminSubMode == 'join',
                    title: 'Join an Existing Entity',
                    subtitle:
                        'You must be connected to the same Wi-Fi network as a current Admin',
                    onTap: () =>
                        _updateState(() => _onboardingAdminSubMode = 'join'),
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
                          _updateState(() => _onboardingRememberUnlock = v),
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
                        onTap: () => _updateState(() => _onboardingStep -= 1),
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
                          _updateState(() => _onboardingStep = 1);
                          return;
                        }
                        if (isAdminRole && _onboardingStep == 1) {
                          final eng = widget.engine;
                          if (eng == null) {
                            _showStatusBanner(
                              'Native DNS engine unavailable — cannot complete Admin setup.',
                              isError: true,
                            );
                            return;
                          }
                          if (_onboardingAdminSubMode == 'create') {
                            if (_adminPasswordController.text !=
                                _adminPasswordConfirmController.text) {
                              _showStatusBanner('Passwords do not match.',
                                  isError: true);
                              return;
                            }
                            try {
                              final dash = await eng.setupAdminAccount(
                                pseudo: _deviceNameController.text.trim(),
                                email: _adminEmailController.text.trim(),
                                password: _adminPasswordController.text,
                                rememberUnlock: _onboardingRememberUnlock,
                              );
                              if (!mounted) return;
                              _updateState(() => _applyDashboardDto(dash));
                            } catch (e) {
                              if (mounted) {
                                _showStatusBanner('Admin setup error: $e',
                                    isError: true);
                              }
                              return;
                            }
                          } else if (_onboardingAdminSubMode == 'join') {
                            try {
                              final dash = await eng.completeAdminElevation2fa(
                                approvalJson:
                                    _elevApprovalJsonController.text.trim(),
                                ephemeralSkHex: _pendingElevEphemeralSk,
                                email: _elevEmailController.text.trim(),
                                password: _elevPasswordController.text,
                                code2fa: _elevCode2faController.text.trim(),
                              );
                              if (!mounted) return;
                              _updateState(() => _applyDashboardDto(dash));
                            } catch (e) {
                              if (mounted) {
                                _showStatusBanner('Admin 2FA join error: $e',
                                    isError: true);
                              }
                              return;
                            }
                          }
                          if (!mounted) return;
                          _updateState(() => _onboardingStep = 2);
                          return;
                        }
                        if (_onboardingStep < totalSteps - 1) {
                          _updateState(() => _onboardingStep += 1);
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
                    _showStatusBanner(
                      'Cannot unlock: native engine unavailable',
                      isError: true,
                    );
                    return;
                  }
                  try {
                    final dash = await eng.unlockAdmin(
                      password: _unlockPasswordController.text,
                    );
                    if (!mounted) return;
                    _unlockPasswordController.clear();
                    _updateState(() => _applyDashboardDto(dash));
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
        _updateState(() {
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

}
