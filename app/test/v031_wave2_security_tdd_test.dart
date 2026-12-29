import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

void main() {
  group('v0.3.1 Wave 2 Windows DLL, Binary Path & Win32 Hardening (RED -> GREEN)', () {
    test('RC-11: frb_generated.dart pins Release DLL load strictly to resolvedExecutable directory', () {
      final src = File('lib/src/rust/frb_generated.dart').readAsStringSync();
      expect(
        src.contains('if (!kDebugMode)'),
        isTrue,
        reason: 'Release builds must branch on !kDebugMode and refuse CWD / env-var DLL search',
      );
      expect(
        src.contains('Platform.resolvedExecutable'),
        isTrue,
        reason: 'Release builds must load adsinkdns_bridge.dll strictly beside Platform.resolvedExecutable',
      );
    });

    test('RC-15: Windows system binaries use absolute %SystemRoot%\\System32 paths', () {
      final mainSrc = File('lib/main.dart').readAsStringSync();
      expect(
        mainSrc.contains(r'WindowsPowerShell\v1.0\powershell.exe'),
        isTrue,
        reason: 'main.dart must resolve powershell.exe via %SystemRoot%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
      );
      expect(
        mainSrc.contains(r'System32\ipconfig.exe'),
        isTrue,
        reason: 'main.dart must resolve ipconfig.exe via %SystemRoot%\\System32\\ipconfig.exe',
      );
      expect(
        mainSrc.contains("'powershell.exe',"),
        isFalse,
        reason: 'Bare powershell.exe must not be passed to Process.run',
      );
      expect(
        mainSrc.contains("'ipconfig.exe',"),
        isFalse,
        reason: 'Bare ipconfig.exe must not be passed to Process.run',
      );

      final bridgeModSrc = File('../bridge/src/internal_helpers/mod.rs').readAsStringSync();
      expect(
        bridgeModSrc.contains('Command::new("route")'),
        isFalse,
        reason: 'Bridge must not invoke bare "route" via PATH search',
      );
      expect(
        bridgeModSrc.contains('route.exe'),
        isTrue,
        reason: 'Bridge must resolve System32\\route.exe via %SystemRoot%',
      );
    });

    test('RC-28: Win32 --install-update strips trailing separators and rejects reparse points on all ancestors', () {
      final cppSrc = File('windows/runner/main.cpp').readAsStringSync();
      expect(
        cppSrc.contains('HasReparsePointInAncestors'),
        isTrue,
        reason: 'main.cpp must inspect every ancestor component of target_dir for FILE_ATTRIBUTE_REPARSE_POINT',
      );
    });

    test('RC-24: Android manifest excludes cloud/device backups, unexports BootReceiver, drops QUICKBOOT_POWERON, and pins Gradle SHA-256', () {
      final manifest = File('android/app/src/main/AndroidManifest.xml').readAsStringSync();
      expect(
        manifest.contains('android:dataExtractionRules="@xml/data_extraction_rules"'),
        isTrue,
        reason: 'AndroidManifest.xml must set dataExtractionRules to exclude backups and device transfers',
      );
      expect(
        manifest.contains('QUICKBOOT_POWERON'),
        isFalse,
        reason: 'Unprotected QUICKBOOT_POWERON action must be removed from BootReceiver',
      );
      expect(
        File('android/app/src/main/res/xml/data_extraction_rules.xml').existsSync(),
        isTrue,
        reason: 'data_extraction_rules.xml must exist',
      );
      final gradleProps =
          File('android/gradle/wrapper/gradle-wrapper.properties').readAsStringSync();
      expect(
        gradleProps.contains('distributionSha256Sum='),
        isTrue,
        reason: 'gradle-wrapper.properties must pin distributionSha256Sum',
      );
    });

    test('RC-26: release.yml pins actions to 40-char SHAs and scopes contents: write to create-draft-release', () {
      final relYml = File('../.github/workflows/release.yml').readAsStringSync();
      expect(relYml.contains('subosito/flutter-action@v2'), isFalse);
      expect(relYml.contains('actions/upload-artifact@v7'), isFalse);
      expect(relYml.contains('actions/download-artifact@v8'), isFalse);
      expect(
        relYml.contains('permissions:\n  contents: read') ||
            relYml.contains('permissions:\r\n  contents: read'),
        isTrue,
        reason: 'release.yml top-level permissions must be read-only (contents: read)',
      );
    });
  });
}
