import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

void main() {
  group('Cross-OS Self-Update & Package Replacement Baseline Contracts', () {
    test(
      'Windows runner cleans up tray icon on explicit exit and uses wWinMain entrypoint',
      () {
        final mainCpp = File('windows/runner/main.cpp').readAsStringSync();
        final windowCpp =
            File('windows/runner/flutter_window.cpp').readAsStringSync();

        expect(mainCpp.contains('wWinMain'), isTrue);
        expect(windowCpp.contains('RemoveTrayIcon()'), isTrue);
        expect(windowCpp.contains('kTrayCmdExit'), isTrue);
        expect(windowCpp.contains('force_quit_ = true;'), isTrue);
      },
    );

    test(
      'Android manifest wires PackageReplacedReceiver to MY_PACKAGE_REPLACED for post-update VPN resume',
      () {
        final manifest =
            File('android/app/src/main/AndroidManifest.xml').readAsStringSync();
        final receiver = File(
          'android/app/src/main/kotlin/com/adsinkdns/app/PackageReplacedReceiver.kt',
        ).readAsStringSync();

        expect(
          manifest.contains('com.adsinkdns.app.PackageReplacedReceiver'),
          isTrue,
        );
        expect(
          manifest.contains('android.intent.action.MY_PACKAGE_REPLACED'),
          isTrue,
        );
        expect(receiver.contains('BootAutoStartHelper.readState'), isTrue);
        expect(receiver.contains('AdSinkDnsVpnService.ACTION_START'), isTrue);
      },
    );

    test(
      'Windows --install-update rejects destination symlinks/junctions and enforces canon_dst confinement',
      () {
        final mainCpp = File('windows/runner/main.cpp').readAsStringSync();
        expect(mainCpp.contains('IsPathConfinedWithoutSymlinks'), isTrue);
        expect(mainCpp.contains('fs::is_symlink(dst, ec)'), isTrue);
      },
    );
  });
}
