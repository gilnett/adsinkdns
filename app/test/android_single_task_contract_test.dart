import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

void main() {
  test(
    'Android MainActivity uses singleTask launchMode without empty taskAffinity to prevent duplicate Recents tasks',
    () {
      final manifest =
          File('android/app/src/main/AndroidManifest.xml').readAsStringSync();
      expect(
        manifest.contains('android:launchMode="singleTask"'),
        isTrue,
        reason:
            'MainActivity must use singleTask so launcher, notification, and post-update intents reuse one task',
      );
      expect(
        manifest.contains('android:taskAffinity=""'),
        isFalse,
        reason:
            'Empty taskAffinity causes Android to spawn duplicate AdSinkDNS tasks after updates',
      );
    },
  );
}
