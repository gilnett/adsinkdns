/// Pure helpers for Desktop opt-in GitHub Releases update checking.
class GitHubReleaseCheckResult {
  const GitHubReleaseCheckResult({
    required this.latestTag,
    required this.hasUpdate,
    required this.hasChecksums,
    required this.downloadUrl,
  });

  final String latestTag;
  final bool hasUpdate;
  final bool hasChecksums;
  final String? downloadUrl;
}

const String kGitHubReleasesApiUrl =
    'https://api.github.com/repos/gilnett/adsinkdns/releases/latest';

/// Allows only HTTPS URLs pointing to the official GitHub releases path.
bool isTrustedGitHubReleaseUrl(String rawUrl) {
  final trimmed = rawUrl.trim();
  if (trimmed.isEmpty || trimmed.contains(RegExp(r'[\s\x00-\x1f]'))) {
    return false;
  }
  final uri = Uri.tryParse(trimmed);
  if (uri == null) return false;
  if (uri.scheme.toLowerCase() != 'https') return false;
  if (uri.host.toLowerCase() != 'github.com') return false;
  if (uri.hasPort && uri.port != 443) return false;
  if (uri.userInfo.isNotEmpty) return false;
  final lowerPath = uri.path.toLowerCase();
  return lowerPath.startsWith('/gilnett/adsinkdns/releases/');
}

bool isNewerSemVer(String latest, String current) {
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

GitHubReleaseCheckResult parseGitHubReleasePayload(
  Map<String, dynamic> decoded, {
  required String currentVersion,
}) {
  final latestTag = (decoded['tag_name'] ?? '').toString().trim();
  final assets = (decoded['assets'] as List<dynamic>? ?? const <dynamic>[]);

  var hasChecksums = false;
  String? installerUrl;

  for (final item in assets) {
    if (item is! Map<String, dynamic>) continue;
    final name = (item['name'] ?? '').toString().trim();
    final upperName = name.toUpperCase();
    if (upperName == 'SHA256SUMS.TXT') {
      hasChecksums = true;
    }
    final lowerName = name.toLowerCase();
    if (installerUrl == null &&
        lowerName.endsWith('.exe') &&
        lowerName.contains('windows')) {
      final candidate = (item['browser_download_url'] ?? '').toString().trim();
      if (isTrustedGitHubReleaseUrl(candidate)) {
        installerUrl = candidate;
      }
    }
  }

  final htmlUrl = (decoded['html_url'] ?? '').toString().trim();
  final fallbackUrl = isTrustedGitHubReleaseUrl(htmlUrl) ? htmlUrl : null;
  final targetUrl = installerUrl ?? fallbackUrl;

  final normalizedLatest =
      latestTag.startsWith('v') ? latestTag.substring(1) : latestTag;
  final hasUpdate = isNewerSemVer(normalizedLatest, currentVersion);

  return GitHubReleaseCheckResult(
    latestTag: latestTag,
    hasUpdate: hasUpdate,
    hasChecksums: hasChecksums,
    downloadUrl: targetUrl,
  );
}
