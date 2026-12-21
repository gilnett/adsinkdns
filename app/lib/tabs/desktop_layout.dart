part of '../main.dart';

extension _DesktopLayoutUI on _AdSinkDnsAppState {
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
                      _updateState(() => _sidebarCollapsed = !_sidebarCollapsed),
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
                                onTap: () => _updateState(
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
              if (entry.blocked) ...<Widget>[
                const SizedBox(width: 6),
                _buildActionButton(
                  key: Key('log_allow_btn_${entry.domain}'),
                  label: 'Allow',
                  primary: false,
                  onTap: () => _addAllowlistDomain(entry.domain),
                ),
              ],
            ],
          );
        },
      ),
    );
  }

}
