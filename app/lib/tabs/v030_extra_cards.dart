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
      final isUpToDate = normalizedLatest == _appVersion;
      _updateState(() {
        _updateCheckStatus = isUpToDate
            ? 'Up to date (v$_appVersion)'
            : 'Update available: $latestTag (${hasChecksums ? 'SHA256SUMS verified asset present' : 'verify checksum manually'})';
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
}
