import 'dart:io';

import 'package:adsinkdns_app/utils/github_release_updater.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('v0.3.1 Wave 1.5 Desktop GitHub Releases Updater (RED -> GREEN)', () {
    test('isTrustedGitHubReleaseUrl accepts only HTTPS github.com/gilnett/adsinkdns/releases/ URLs', () {
      expect(
        isTrustedGitHubReleaseUrl(
          'https://github.com/gilnett/adsinkdns/releases/download/v0.3.2/AdSinkDNS-v0.3.2-windows-x86_64-setup.exe',
        ),
        isTrue,
      );
      expect(
        isTrustedGitHubReleaseUrl(
          'https://github.com/gilnett/adsinkdns/releases/tag/v0.3.2',
        ),
        isTrue,
      );

      // Untrusted schemes, hosts, and paths must be rejected
      expect(
        isTrustedGitHubReleaseUrl(
          'http://github.com/gilnett/adsinkdns/releases/tag/v0.3.2',
        ),
        isFalse,
      );
      expect(
        isTrustedGitHubReleaseUrl(
          'https://evil.example.com/gilnett/adsinkdns/releases/tag/v0.3.2',
        ),
        isFalse,
      );
      expect(
        isTrustedGitHubReleaseUrl(
          'https://github.com/otheruser/adsinkdns/releases/tag/v0.3.2',
        ),
        isFalse,
      );
      expect(
        isTrustedGitHubReleaseUrl('javascript:alert(1)'),
        isFalse,
      );
    });

    test('parseGitHubReleasePayload picks Windows setup .exe asset and detects checksums', () {
      final info = parseGitHubReleasePayload(
        <String, dynamic>{
          'tag_name': 'v0.4.0',
          'html_url': 'https://github.com/gilnett/adsinkdns/releases/tag/v0.4.0',
          'assets': <Map<String, dynamic>>[
            <String, dynamic>{
              'name': 'AdSinkDNS-v0.4.0-windows-x86_64-portable.zip',
              'browser_download_url':
                  'https://github.com/gilnett/adsinkdns/releases/download/v0.4.0/AdSinkDNS-v0.4.0-windows-x86_64-portable.zip',
            },
            <String, dynamic>{
              'name': 'AdSinkDNS-v0.4.0-windows-x86_64-setup.exe',
              'browser_download_url':
                  'https://github.com/gilnett/adsinkdns/releases/download/v0.4.0/AdSinkDNS-v0.4.0-windows-x86_64-setup.exe',
            },
            <String, dynamic>{
              'name': 'SHA256SUMS.txt',
              'browser_download_url':
                  'https://github.com/gilnett/adsinkdns/releases/download/v0.4.0/SHA256SUMS.txt',
            },
          ],
        },
        currentVersion: '0.3.0',
      );

      expect(info.hasUpdate, isTrue);
      expect(info.latestTag, 'v0.4.0');
      expect(info.hasChecksums, isTrue);
      expect(
        info.downloadUrl,
        'https://github.com/gilnett/adsinkdns/releases/download/v0.4.0/AdSinkDNS-v0.4.0-windows-x86_64-setup.exe',
      );
    });

    test('parseGitHubReleasePayload rejects untrusted installer URL and falls back to trusted html_url', () {
      final info = parseGitHubReleasePayload(
        <String, dynamic>{
          'tag_name': 'v0.4.0',
          'html_url': 'https://github.com/gilnett/adsinkdns/releases/tag/v0.4.0',
          'assets': <Map<String, dynamic>>[
            <String, dynamic>{
              'name': 'AdSinkDNS-v0.4.0-windows-x86_64-setup.exe',
              'browser_download_url': 'https://evil.example.com/malware.exe',
            },
          ],
        },
        currentVersion: '0.3.0',
      );

      expect(info.hasUpdate, isTrue);
      expect(
        info.downloadUrl,
        'https://github.com/gilnett/adsinkdns/releases/tag/v0.4.0',
      );
    });

    test('parseGitHubReleasePayload reports up-to-date when latest <= current', () {
      final same = parseGitHubReleasePayload(
        <String, dynamic>{
          'tag_name': 'v0.3.1',
          'html_url': 'https://github.com/gilnett/adsinkdns/releases/tag/v0.3.1',
          'assets': const <dynamic>[],
        },
        currentVersion: '0.3.1',
      );
      expect(same.hasUpdate, isFalse);

      final older = parseGitHubReleasePayload(
        <String, dynamic>{
          'tag_name': 'v0.3.0',
          'html_url': 'https://github.com/gilnett/adsinkdns/releases/tag/v0.3.0',
          'assets': const <dynamic>[],
        },
        currentVersion: '0.3.1',
      );
      expect(older.hasUpdate, isFalse);
    });

    test('Desktop updater uses GitHub Releases API with confirmation dialog and Android omits updater UI', () {
      final extraCardsSrc = File('lib/tabs/v030_extra_cards.dart').readAsStringSync();
      expect(
        extraCardsSrc.contains('https://api.github.com/repos/gilnett/adsinkdns/releases/latest'),
        isTrue,
        reason: 'Desktop opt-in updater must query GitHub Releases API',
      );
      expect(
        extraCardsSrc.contains('codeberg.org/api/v1/repos/gilnett/adsinkdns/releases/latest'),
        isFalse,
        reason: 'Old Codeberg releases endpoint must be replaced by GitHub Releases',
      );
      expect(
        extraCardsSrc.contains('Open on GitHub'),
        isTrue,
        reason: 'Desktop updater must show a confirmation dialog redirecting to GitHub',
      );
      expect(
        extraCardsSrc.contains('if (_isAndroid) return const SizedBox.shrink();'),
        isTrue,
        reason: '_buildReleaseUpdaterCard must be hidden on Android',
      );

      final mobileSettingsSrc =
          File('lib/tabs/sync_and_settings_tabs.dart').readAsStringSync();
      expect(
        mobileSettingsSrc.contains('_buildReleaseUpdaterCard()'),
        isFalse,
        reason: 'Android mobile Settings must not include an integrated updater card',
      );
    });
  });
}
