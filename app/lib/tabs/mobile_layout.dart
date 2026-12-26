part of '../main.dart';

extension _MobileLayoutUI on _AdSinkDnsAppState {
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
                onTap: () => _updateState(() => _currentTab = AdSinkDnsTab.home),
              ),
              const SizedBox(width: 14),
              _buildMobileTopIconButton(
                key: const Key('mob_top_filters_btn'),
                icon: Icons.layers_outlined,
                tooltip: 'Filter Lists',
                onTap: () => _updateState(() => _currentTab = AdSinkDnsTab.filters),
              ),
            ],
          ),
          Row(
            children: <Widget>[
              _buildMobileTopIconButton(
                key: const Key('mob_top_sync_btn'),
                icon: Icons.qr_code_scanner_rounded,
                tooltip: 'Config Sync',
                onTap: () => _updateState(() => _currentTab = AdSinkDnsTab.sync),
              ),
              const SizedBox(width: 14),
              _buildMobileTopIconButton(
                key: const Key('mob_top_logs_btn'),
                icon: Icons.bar_chart_rounded,
                tooltip: 'DNS Query Logs',
                onTap: () => _updateState(() => _currentTab = AdSinkDnsTab.logs),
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
                  onTap: () => _updateState(() => _currentTab = AdSinkDnsTab.logs),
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
                      _updateState(() => _currentTab = AdSinkDnsTab.settings),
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
                  onTap: () => _updateState(() => _currentTab = AdSinkDnsTab.sync),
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
                      _updateState(() => _currentTab = AdSinkDnsTab.filters),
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
                onTap: () => _updateState(() => _currentTab = AdSinkDnsTab.logs),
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
                onTap: () => _updateState(() => _currentTab = AdSinkDnsTab.logs),
              ),
            ),
          ],
        ),
        const SizedBox(height: 10),
        _buildClickable(
          key: const Key('mob_kpi_block_rate_card'),
          onTap: () => _updateState(() => _currentTab = AdSinkDnsTab.filters),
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
                onTap: () => _updateState(() => _currentTab = AdSinkDnsTab.sync),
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
          onTap: () => _updateState(() => _logFilter = LogFilterMode.all),
        ),
        _buildFilterChipButton(
          key: const Key('log_filter_blocked'),
          label:
              'Blocked (${_recentLogs.where((l) => l.blocked).length})',
          selected: _logFilter == LogFilterMode.blocked,
          onTap: () => _updateState(() => _logFilter = LogFilterMode.blocked),
        ),
        _buildFilterChipButton(
          key: const Key('log_filter_allowed'),
          label:
              'Allowed (${_recentLogs.where((l) => !l.blocked).length})',
          selected: _logFilter == LogFilterMode.allowed,
          onTap: () => _updateState(() => _logFilter = LogFilterMode.allowed),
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
          Column(
            crossAxisAlignment: CrossAxisAlignment.end,
            children: <Widget>[
              Text(
                entry.blocked ? 'Blocked' : 'Allowed',
                style: TextStyle(
                  fontSize: 11.5,
                  fontWeight: FontWeight.w700,
                  color: entry.blocked ? _redBlock : _greenMain,
                ),
              ),
              if (entry.blocked) ...<Widget>[
                const SizedBox(height: 4),
                _buildActionButton(
                  key: Key('log_allow_btn_${entry.domain}'),
                  label: 'Allow',
                  primary: false,
                  onTap: () => _addAllowlistDomain(entry.domain),
                ),
              ],
            ],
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
                'Blacklist',
                style: TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w700,
                  color: _textMain,
                ),
              ),
              const SizedBox(height: 4),
              Text(
                'Add a custom filter list URL (hosts/AdBlock format) or a specific domain to block. '
                'Its reference URL or rule is included when syncing with your phone.',
                style: TextStyle(fontSize: 11.5, color: _textSub),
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
        _buildAllowlistSection(isDesktop: false),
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

}
