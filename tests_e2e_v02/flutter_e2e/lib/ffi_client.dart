import 'dart:convert';
import 'dart:ffi' as ffi;
import 'dart:io';

import 'package:ffi/ffi.dart';

typedef _FfiJsonCallNative = ffi.Pointer<ffi.Uint8> Function(
  ffi.Pointer<ffi.Uint8> actionPtr,
  ffi.Uint32 actionLen,
  ffi.Pointer<ffi.Uint8> argsPtr,
  ffi.Uint32 argsLen,
  ffi.Pointer<ffi.Uint32> outLen,
);

typedef _FfiJsonCallDart = ffi.Pointer<ffi.Uint8> Function(
  ffi.Pointer<ffi.Uint8> actionPtr,
  int actionLen,
  ffi.Pointer<ffi.Uint8> argsPtr,
  int argsLen,
  ffi.Pointer<ffi.Uint32> outLen,
);

typedef _FfiFreeBufNative = ffi.Void Function(
  ffi.Pointer<ffi.Uint8> ptr,
  ffi.Uint32 len,
);

typedef _FfiFreeBufDart = void Function(
  ffi.Pointer<ffi.Uint8> ptr,
  int len,
);

class FfiCallException implements Exception {
  FfiCallException({
    required this.errorKind,
    required this.message,
    required this.envelope,
  });

  final String errorKind;
  final String message;
  final Map<String, dynamic> envelope;

  @override
  String toString() => 'FfiCallException($errorKind): $message';
}

String _joinPath(String base, List<String> segments) {
  final sep = Platform.pathSeparator;
  final trimmedBase = base.endsWith(sep) || base.endsWith('/')
      ? base.substring(0, base.length - 1)
      : base;
  return <String>[trimmedBase, ...segments].join(sep);
}

List<String> _buildDllCandidates(List<String> relativeSuffix) {
  final candidates = <String>[
    _joinPath('.', <String>['..', '..', ...relativeSuffix]),
    _joinPath('.', relativeSuffix),
    _joinPath('.', <String>['adsinkdns', ...relativeSuffix]),
  ];

  Directory current = Directory.current.absolute;
  for (int i = 0; i < 6; i++) {
    candidates.add(_joinPath(current.path, relativeSuffix));
    final parent = current.parent;
    if (parent.path == current.path) {
      break;
    }
    current = parent;
  }
  return candidates;
}

/// Resolves the AdSinkDNS bridge DLL path using explicit override,
/// `ADSINKDNS_BRIDGE_DLL`, `app/adsinkdns_bridge.dll`,
/// `target/release/adsinkdns_bridge.dll`, and
/// `target/debug/adsinkdns_bridge.dll` in order.
String resolveBridgeDllPath({String? explicitPath}) {
  final trimmedExplicit = explicitPath?.trim();
  if (trimmedExplicit != null && trimmedExplicit.isNotEmpty) {
    final file = File(trimmedExplicit);
    if (!file.existsSync()) {
      throw StateError(
        'Explicit bridge DLL path does not exist: $trimmedExplicit',
      );
    }
    return file.absolute.path;
  }

  final envPath = Platform.environment['ADSINKDNS_BRIDGE_DLL']?.trim();
  if (envPath != null && envPath.isNotEmpty) {
    final file = File(envPath);
    if (!file.existsSync()) {
      throw StateError(
        'ADSINKDNS_BRIDGE_DLL points to a missing file: $envPath',
      );
    }
    return file.absolute.path;
  }

  final searched = <String>{};
  final appCandidates = _buildDllCandidates(
    const <String>['app', 'adsinkdns_bridge.dll'],
  );
  final releaseCandidates = _buildDllCandidates(
    const <String>['target', 'release', 'adsinkdns_bridge.dll'],
  );
  final debugCandidates = _buildDllCandidates(
    const <String>['target', 'debug', 'adsinkdns_bridge.dll'],
  );

  for (final candidate in <String>[
    ...appCandidates,
    ...releaseCandidates,
    ...debugCandidates,
  ]) {
    final normalized = File(candidate).absolute.path;
    searched.add(normalized);
    if (File(normalized).existsSync()) {
      return normalized;
    }
  }

  throw StateError(
    'Unable to locate adsinkdns_bridge.dll from ${Directory.current.path}. '
    'Searched: ${searched.join(', ')}',
  );
}

/// Opaque-box C-ABI client wrapping `adsinkdns_ffi_json_call` and
/// `adsinkdns_ffi_free_buf` with zero dependency on `package:adsinkdns_app`.
class FfiBridgeClient {
  FfiBridgeClient._(this.dllPath, ffi.DynamicLibrary library)
      : _jsonCall = library.lookupFunction<_FfiJsonCallNative, _FfiJsonCallDart>(
          'adsinkdns_ffi_json_call',
        ),
        _freeBuf = library.lookupFunction<_FfiFreeBufNative, _FfiFreeBufDart>(
          'adsinkdns_ffi_free_buf',
        );

  /// Opens the native bridge DLL lazily at call time (never at import time).
  factory FfiBridgeClient.open({String? dllPath}) {
    final resolvedPath = resolveBridgeDllPath(explicitPath: dllPath);
    final library = ffi.DynamicLibrary.open(resolvedPath);
    return FfiBridgeClient._(resolvedPath, library);
  }

  final String dllPath;
  final _FfiJsonCallDart _jsonCall;
  final _FfiFreeBufDart _freeBuf;

  /// Invokes `adsinkdns_ffi_json_call` and returns the full JSON envelope
  /// (`{ok, data?, error_kind?, error?}`).
  Map<String, dynamic> call(
    String action, [
    Map<String, dynamic> args = const <String, dynamic>{},
  ]) {
    final actionBytes = utf8.encode(action);
    final argsBytes = utf8.encode(jsonEncode(args));

    ffi.Pointer<ffi.Uint8>? actionPtr;
    ffi.Pointer<ffi.Uint8>? argsPtr;
    ffi.Pointer<ffi.Uint32>? outLenPtr;

    try {
      actionPtr = calloc<ffi.Uint8>(actionBytes.length + 1);
      if (actionBytes.isNotEmpty) {
        actionPtr.asTypedList(actionBytes.length).setAll(0, actionBytes);
      }

      argsPtr = calloc<ffi.Uint8>(argsBytes.length + 1);
      if (argsBytes.isNotEmpty) {
        argsPtr.asTypedList(argsBytes.length).setAll(0, argsBytes);
      }

      outLenPtr = calloc<ffi.Uint32>(1);
      outLenPtr.value = 0;

      final resPtr = _jsonCall(
        actionPtr,
        actionBytes.length,
        argsPtr,
        argsBytes.length,
        outLenPtr,
      );
      final outLen = outLenPtr.value;

      if (resPtr == ffi.nullptr) {
        throw StateError(
          'adsinkdns_ffi_json_call returned null pointer for action "$action".',
        );
      }

      late final String rawJson;
      try {
        if (outLen == 0) {
          throw StateError(
            'adsinkdns_ffi_json_call returned zero-length output for "$action".',
          );
        }
        rawJson = utf8.decode(resPtr.asTypedList(outLen));
      } finally {
        if (outLen > 0) {
          _freeBuf(resPtr, outLen);
        }
      }

      final decoded = jsonDecode(rawJson);
      if (decoded is! Map<String, dynamic>) {
        throw FormatException(
          'Expected JSON object envelope from FFI action "$action", '
          'got ${decoded.runtimeType}.',
        );
      }
      return decoded;
    } finally {
      if (outLenPtr != null) {
        calloc.free(outLenPtr);
      }
      if (argsPtr != null) {
        calloc.free(argsPtr);
      }
      if (actionPtr != null) {
        calloc.free(actionPtr);
      }
    }
  }

  /// Invokes [call] and returns `res['data']`, or throws [FfiCallException]
  /// when `ok != true`.
  dynamic callData(
    String action, [
    Map<String, dynamic> args = const <String, dynamic>{},
  ]) {
    final res = call(action, args);
    if (res['ok'] != true) {
      throw FfiCallException(
        errorKind: (res['error_kind'] ?? 'Unknown').toString(),
        message: (res['error'] ?? 'Unknown FFI error').toString(),
        envelope: res,
      );
    }
    return res['data'];
  }

  /// Initializes an isolated engine instance using `'init'` and returns its
  /// `engine_id`.
  int initEngine(
    Directory tempDir, {
    String deviceName = 'AdSinkDNS-E2E',
    int dnsPort = 0,
  }) {
    final data = callData(
      'init',
      <String, dynamic>{
        'data_dir': tempDir.path,
        'device_name': deviceName,
        'dns_port': dnsPort,
      },
    );
    if (data is! Map<String, dynamic> || data['engine_id'] is! num) {
      throw StateError('Unexpected init response payload: $data');
    }
    return (data['engine_id'] as num).toInt();
  }

  /// Shuts down a previously initialized engine using `'shutdown'`.
  bool shutdownEngine(int engineId) {
    final res = call(
      'shutdown',
      <String, dynamic>{'engine_id': engineId},
    );
    return res['ok'] == true;
  }

  /// Mutates the trailing BLAKE3 MAC byte of an `AD2:` or `PS1:` short sync code while
  /// preserving exact length and canonical base64url trailing padding bits.
  String tamperShortSyncCodeMac(String syncCode) {
    final String prefix;
    if (syncCode.startsWith('AD2:')) {
      prefix = 'AD2:';
    } else if (syncCode.startsWith('PS1:')) {
      prefix = 'PS1:';
    } else {
      throw ArgumentError.value(syncCode, 'syncCode', 'Expected AD2: or PS1: prefix');
    }
    final encoded = syncCode.substring(prefix.length);
    final bytes = base64Url.decode(base64Url.normalize(encoded));
    if (bytes.isEmpty) {
      throw ArgumentError.value(syncCode, 'syncCode', 'Empty $prefix payload');
    }
    bytes[bytes.length - 1] ^= 0x01;
    final reEncoded = base64Url.encode(bytes).replaceAll('=', '');
    return '$prefix$reEncoded';
  }

  /// Mutates `dev_name` inside a JSON `qr_json` payload without re-signing
  /// its Ed25519 signature so cryptographic verification fails.
  String tamperQrJsonField(
    String qrJson, {
    String devName = 'Tampered-Attacker',
  }) {
    final decoded = jsonDecode(qrJson);
    if (decoded is! Map<String, dynamic>) {
      throw const FormatException('Expected JSON object for qr_json');
    }
    decoded['dev_name'] = devName;
    return jsonEncode(decoded);
  }

  /// Executes [count] sequential `dns_lookup_test` calls (`<prefix><i>.example.com`)
  /// against [engineId].
  void recordSequentialDnsQueries(
    int engineId, {
    required int count,
    String prefix = 'test-query-',
  }) {
    for (int i = 0; i < count; i++) {
      callData('dns_lookup_test', <String, dynamic>{
        'engine_id': engineId,
        'domain': '$prefix$i.example.com',
      });
    }
  }

  /// Creates an isolated temporary `data_dir` for a test case.
  static Directory createTempDataDir([String prefix = 'adsinkdns_e2e_']) {
    return Directory.systemTemp.createTempSync(prefix);
  }

  /// Recursively deletes a temporary `data_dir` created for a test case.
  static void cleanupTempDataDir(Directory dir) {
    if (dir.existsSync()) {
      dir.deleteSync(recursive: true);
    }
  }
}
