part of '../main.dart';

const int _maxReleaseResponseBytes = 256 * 1024;

extension _V030ExtraCardsUI on _AdSinkDnsAppState {
  Future<void> _checkForUpdatesOptIn() async {
    if (_isCheckingUpdates) return;
    _updateState(() {
      _isCheckingUpdates = true;
      _updateCheckStatus = 'Checking Codeberg Releases...';
    });
    final client = HttpClient();
    client.connectionTimeout = const Duration(seconds: 8);
    try {
      final req = await client
          .getUrl(
            Uri.parse(
              'https://codeberg.org/api/v1/repos/gilnett/adsinkdns/releases/latest',
            ),
          )
          .timeout(const Duration(seconds: 10));
      req.headers.set(HttpHeaders.acceptHeader, 'application/json');
      req.headers.set(HttpHeaders.userAgentHeader, 'AdSinkDNS/$_appVersion');
      final res = await req.close().timeout(const Duration(seconds: 10));
      if (res.statusCode != 200) {
        throw HttpException('HTTP ${res.statusCode}');
      }
      final bodyBytes = <int>[];
      await for (final chunk in res.timeout(const Duration(seconds: 10))) {
        if (bodyBytes.length + chunk.length > _maxReleaseResponseBytes) {
          throw const FormatException('Release response exceeds 256 KiB limit');
        }
        bodyBytes.addAll(chunk);
      }
      final body = utf8.decode(bodyBytes);
      final decoded = jsonDecode(body);
      if (decoded is! Map<String, dynamic>) {
        throw const FormatException('Unexpected release response format');
      }
      final latestTag = (decoded['tag_name'] ?? '').toString().trim();
      final assets = (decoded['assets'] as List<dynamic>? ?? const <dynamic>[]);
      final hasChecksums = assets.any(
        (a) =>
            a is Map<String, dynamic> &&
            (a['name'] ?? '').toString().toUpperCase() == 'SHA256SUMS.TXT',
      );
      final normalizedLatest =
          latestTag.startsWith('v') ? latestTag.substring(1) : latestTag;
      final hasUpdate = _isNewerSemVer(normalizedLatest, _appVersion);
      _updateState(() {
        _updateCheckStatus = !hasUpdate
            ? 'Up to date (v$_appVersion)'
            : 'Update available: $latestTag (${hasChecksums ? 'SHA256SUMS.txt asset listed; verify locally' : 'verify checksum manually'})';
      });
    } catch (e) {
      _updateState(() {
        _updateCheckStatus = 'Update check failed: $e';
      });
      _showStatusBanner('Update check failed: $e', isError: true);
    } finally {
      client.close(force: true);
      if (mounted) {
        _updateState(() {
          _isCheckingUpdates = false;
        });
      }
    }
  }

  bool _isNewerSemVer(String latest, String current) {
    final lParts = latest.split('+').first.split('-').first.split('.');
    final cParts = current.split('+').first.split('-').first.split('.');
    if (lParts.length < 3 || cParts.length < 3) {
      return false;
    }
    for (var i = 0; i < 3; i++) {
      final lVal = int.tryParse(lParts[i]);
      final cVal = int.tryParse(cParts[i]);
      if (lVal == null || cVal == null) {
        return false;
      }
      if (lVal != cVal) {
        return lVal > cVal;
      }
    }
    return false;
  }

  Widget _buildReleaseUpdaterCard() {
    return Container(
      margin: const EdgeInsets.only(bottom: 9),
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: _bgCard,
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: _borderSubtle),
      ),
      child: Row(
        children: <Widget>[
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(
                  'Release Updates (Opt-In)',
                  style: TextStyle(
                    fontSize: 13,
                    fontWeight: FontWeight.w700,
                    color: _textMain,
                  ),
                ),
                const SizedBox(height: 3),
                Text(
                  _updateCheckStatus ??
                      'Zero background checks · Current version v$_appVersion',
                  style: TextStyle(fontSize: 11.5, color: _textSub),
                ),
              ],
            ),
          ),
          const SizedBox(width: 10),
          _buildActionButton(
            key: const Key('setting_check_updates_btn'),
            label: _isCheckingUpdates ? 'Checking...' : 'Check Updates',
            primary: false,
            onTap: _isCheckingUpdates ? null : _checkForUpdatesOptIn,
          ),
        ],
      ),
    );
  }

  Future<void> _addAllowlistDomain(String rawInput) async {
    final cleaned =
        rawInput.trim().toLowerCase().replaceAll(RegExp(r'\.+$'), '');
    final domainRegex = RegExp(
      r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$',
    );
    if (cleaned.isEmpty ||
        cleaned.contains('://') ||
        cleaned.contains(' ') ||
        !domainRegex.hasMatch(cleaned)) {
      _showStatusBanner(
        'Enter a valid domain to allow (e.g. example.com)',
        isError: true,
      );
      return;
    }
    if (_isUserRole &&
        _lastSyncPeerName != null &&
        _lastSyncPeerName!.isNotEmpty) {
      _showStatusBanner(
        'Allowlist is managed by your paired Admin device',
        isError: true,
      );
      return;
    }

    final eng = widget.engine;
    if (eng != null) {
      try {
        await eng.addDnsAllowRule(domain: cleaned);
        await _refreshDashboardOnce();
        unawaited(_triggerAutoSyncIfNeeded());
      } catch (e) {
        _showStatusBanner('Could not allow $cleaned: $e', isError: true);
        return;
      }
    }

    _updateState(() {
      if (!_allowlistDomains.contains(cleaned)) {
        _allowlistDomains = <String>[..._allowlistDomains, cleaned]..sort();
      }
      _allowlistInputController.clear();
    });
    _rebuildLocalSyncCode();
    _showStatusBanner('Allowed $cleaned (and subdomains)');
  }

  Future<void> _removeAllowlistDomain(String domain) async {
    if (_isUserRole &&
        _lastSyncPeerName != null &&
        _lastSyncPeerName!.isNotEmpty) {
      _showStatusBanner(
        'Allowlist is managed by your paired Admin device',
        isError: true,
      );
      return;
    }
    final eng = widget.engine;
    if (eng != null) {
      try {
        await eng.removeDnsAllowRule(domain: domain);
        await _refreshDashboardOnce();
        unawaited(_triggerAutoSyncIfNeeded());
      } catch (e) {
        _showStatusBanner('Could not remove $domain: $e', isError: true);
        return;
      }
    }
    _updateState(() {
      _allowlistDomains =
          _allowlistDomains.where((d) => d != domain).toList();
    });
    _rebuildLocalSyncCode();
    _showStatusBanner('Removed $domain from Allowlist');
  }

  Widget _buildAllowlistContent() {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Text(
          'Add a domain to always allow (overrides all filter lists, including subdomains). '
          'Allowed domains are included when syncing with your phone.',
          style: TextStyle(fontSize: 12, color: _textSub),
        ),
        const SizedBox(height: 8),
        LayoutBuilder(
          builder: (BuildContext context, BoxConstraints constraints) {
            final input = _buildMonoTextField(
              key: const Key('allowlist_domain_input'),
              controller: _allowlistInputController,
              hintText: 'example.com',
            );
            final addBtn = _buildActionButton(
              key: const Key('add_allowlist_domain_btn'),
              label: '+ Allow',
              primary: true,
              onTap: () => _addAllowlistDomain(_allowlistInputController.text),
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
        const SizedBox(height: 10),
        for (final domain in _allowlistDomains) _buildAllowlistRowCard(domain),
      ],
    );
  }

  Widget _buildAllowlistSection({bool isDesktop = true}) {
    return Container(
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
            'Allowlist',
            style: TextStyle(
              fontSize: 12,
              fontWeight: FontWeight.w700,
              color: _textMain,
            ),
          ),
          const SizedBox(height: 4),
          _buildAllowlistContent(),
        ],
      ),
    );
  }

  Widget _buildAllowlistRowCard(String domain) {
    return Container(
      margin: const EdgeInsets.only(bottom: 8),
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 9),
      decoration: BoxDecoration(
        color: _bgCard,
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: _borderSubtle),
      ),
      child: Row(
        children: <Widget>[
          Expanded(
            child: Text(
              domain,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(
                fontSize: 12.5,
                fontFamily: 'Consolas',
                color: _textMain,
              ),
            ),
          ),
          const SizedBox(width: 8),
          _buildActionButton(
            key: Key('remove_allowlist_domain_$domain'),
            label: 'Remove',
            primary: false,
            danger: true,
            onTap: () => _removeAllowlistDomain(domain),
          ),
        ],
      ),
    );
  }
}
