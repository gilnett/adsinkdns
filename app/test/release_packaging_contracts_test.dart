import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

void main() {
  group('Release Packaging, Installer & Test Isolation Contracts', () {
    test('Inno Setup script enforces user-scope silent install, bridge bundling, and Winget filename parity', () {
      final iss = File('../packaging/windows/adsinkdns.iss').readAsStringSync();
      expect(iss.contains('PrivilegesRequired=lowest'), isTrue);
      expect(
        iss.contains('OutputBaseFilename=AdSinkDNS-v{#MyAppVersion}-windows-x86_64-setup'),
        isTrue,
        reason: 'Inno Setup output filename must match release.yml and winget.yml installers-regex',
      );
      expect(iss.contains('CloseApplications=force'), isTrue);
      expect(
        iss.contains('skipifsilent'),
        isTrue,
        reason: '[Run] must include skipifsilent so silent Winget/CI sandbox installs do not hang',
      );
      expect(
        iss.contains(r'Source: "{#ReleaseDir}\*"; DestDir: "{app}"'),
        isTrue,
        reason: 'Inno Setup must bundle the entire Release directory including adsinkdns_bridge.dll',
      );
    });

    test('Winget manifests match repo version, schema 1.28.0, privacy policy, and release URL', () {
      final cargoToml = File('../core/Cargo.toml').readAsStringSync();
      final verMatch =
          RegExp(r'^version\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"', multiLine: true)
              .firstMatch(cargoToml);
      expect(verMatch, isNotNull);
      final ver = verMatch!.group(1)!;

      final versionYaml =
          File('../packaging/winget/gilnett.AdSinkDNS.yaml').readAsStringSync();
      final localeYaml = File('../packaging/winget/gilnett.AdSinkDNS.locale.en-US.yaml')
          .readAsStringSync();
      final installerYaml =
          File('../packaging/winget/gilnett.AdSinkDNS.installer.yaml')
              .readAsStringSync();

      expect(versionYaml.contains('PackageVersion: $ver'), isTrue);
      expect(versionYaml.contains('ManifestVersion: 1.28.0'), isTrue);

      expect(localeYaml.contains('PackageVersion: $ver'), isTrue);
      expect(localeYaml.contains('PrivacyUrl:'), isTrue);
      expect(localeYaml.contains('LicenseUrl:'), isTrue);
      expect(File('../PRIVACY.md').existsSync(), isTrue);

      expect(installerYaml.contains('PackageVersion: $ver'), isTrue);
      expect(
        installerYaml.contains(
          'InstallerUrl: https://github.com/gilnett/adsinkdns/releases/download/v$ver/AdSinkDNS-v$ver-windows-x86_64-setup.exe',
        ),
        isTrue,
      );
      expect(
        RegExp(r'InstallerSha256:\s*[0-9a-fA-F]{64}').hasMatch(installerYaml),
        isTrue,
        reason: 'Winget installer manifest must carry a valid 64-hex SHA-256 hash',
      );
    });

    test('release.yml and winget.yml stay aligned and invoke verify_installers.ps1', () {
      final releaseYml = File('../.github/workflows/release.yml').readAsStringSync();
      final wingetYml = File('../.github/workflows/winget.yml').readAsStringSync();

      expect(
        releaseYml.contains(r'AdSinkDNS-$env:VERSION_TAG-windows-x86_64-setup.exe'),
        isTrue,
      );
      expect(releaseYml.contains('SHA256SUMS.txt'), isTrue);
      expect(
        releaseYml.contains('verify_installers.ps1'),
        isTrue,
        reason: 'release.yml must verify the Windows installer and bundle before uploading artifacts',
      );
      expect(
        releaseYml.contains('https://codeberg.org/api/v1/repos/gilnett/adsinkdns/releases'),
        isTrue,
        reason: 'release.yml must mirror verified release assets to Codeberg Releases',
      );
      expect(
        releaseYml.contains('CODEBERG_TOKEN'),
        isTrue,
        reason: 'release.yml must authenticate Codeberg draft release uploads via CODEBERG_TOKEN secret',
      );
      expect(
        wingetYml.contains(r"installers-regex: 'windows-x86_64-setup\.exe$'"),
        isTrue,
      );
    });

    test('Bridge live DNS tests never combine dns_port = 0 with live UDP client queries', () {
      final wave1Tests =
          File('../bridge/src/internal_helpers/v031_wave1_tdd_tests.rs')
              .readAsStringSync();
      expect(
        wave1Tests.contains('pick_free_loopback_port()'),
        isTrue,
        reason: 'Live DNS proxy tests must bind a free ephemeral loopback port',
      );
      expect(
        wave1Tests.contains('dash_after.total_queries >= 1'),
        isTrue,
        reason: 'Live DNS tests must verify the test engine itself processed the query',
      );
    });
  });
}
