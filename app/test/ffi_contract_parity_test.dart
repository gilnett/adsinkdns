import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

void main() {
  test('Every FFI action invoked in Dart engine.dart exists in Rust ffi_c_api.rs', () {
    final engineDart = File('lib/src/rust/api/engine.dart').readAsStringSync();
    final ffiRust = File('../bridge/src/ffi_c_api.rs').readAsStringSync();

    final dartCallPattern = RegExp(
      r"(?:callJson|callJsonAsync)\(\s*'([a-z0-9_]+)'",
    );
    final rustArmPattern = RegExp(
      r'^\s*"([a-z0-9_]+)"\s*=>',
      multiLine: true,
    );

    final dartActions = dartCallPattern
        .allMatches(engineDart)
        .map((m) => m.group(1)!)
        .toSet();
    final rustActions = rustArmPattern
        .allMatches(ffiRust)
        .map((m) => m.group(1)!)
        .toSet();

    expect(
      dartActions.length,
      greaterThan(25),
      reason: 'Sanity check: engine.dart must expose all core FFI actions',
    );

    final missingInRust = dartActions.difference(rustActions).toList()..sort();
    expect(
      missingInRust,
      isEmpty,
      reason:
          'Dart calls FFI action(s) missing from bridge/src/ffi_c_api.rs: $missingInRust',
    );

    // Explicitly assert critical session actions are wired on both sides
    for (final critical in const <String>[
      'wait_lan_peers_changed',
      'reset_app_state',
      'revoke_lan_peer',
      'clear_revoked_lan_peers',
      'set_lan_sync_enabled',
      'send_config_to_lan_peer',
      'config_sync_export',
      'config_sync_apply',
    ]) {
      expect(dartActions, contains(critical));
      expect(rustActions, contains(critical));
    }
  });

  test('Native bridge library filenames match Windows DLL and Android SO targets', () {
    final frbGenerated = File('lib/src/rust/frb_generated.dart').readAsStringSync();
    expect(frbGenerated.contains("'libadsinkdns_bridge.so'"), isTrue);
    expect(frbGenerated.contains("'adsinkdns_bridge.dll'"), isTrue);
    expect(frbGenerated.contains("'adsinkdns_ffi_json_call'"), isTrue);
    expect(frbGenerated.contains("'adsinkdns_ffi_free_buf'"), isTrue);
  });
}
