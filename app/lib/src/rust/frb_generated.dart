import 'dart:convert';
import 'dart:ffi' as ffi;
import 'dart:io';

import 'package:ffi/ffi.dart';
import 'package:flutter/foundation.dart' show kDebugMode;
import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart';

import 'api/dto.dart';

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

class RustLib {
  RustLib._();

  static final RustLib instance = RustLib._();

  ffi.DynamicLibrary? _dylib;
  _FfiJsonCallDart? _jsonCall;
  _FfiFreeBufDart? _freeBuf;

  static Future<void> init({ExternalLibrary? externalLibrary}) async {
    instance._bind(externalLibrary: externalLibrary);
  }

  static void ensureInitialized() {
    if (instance._jsonCall == null) {
      instance._bind();
    }
  }

  void _bind({ExternalLibrary? externalLibrary}) {
    if (externalLibrary != null) {
      _dylib = externalLibrary.ffiDynamicLibrary;
    } else {
      _dylib ??= _openDefaultDynamicLibrary();
    }

    final lib = _dylib!;
    _jsonCall = lib.lookupFunction<_FfiJsonCallNative, _FfiJsonCallDart>(
      'adsinkdns_ffi_json_call',
    );
    _freeBuf = lib.lookupFunction<_FfiFreeBufNative, _FfiFreeBufDart>(
      'adsinkdns_ffi_free_buf',
    );
  }

  static ffi.DynamicLibrary _openDefaultDynamicLibrary() {
    if (Platform.isAndroid) {
      return ffi.DynamicLibrary.open('libadsinkdns_bridge.so');
    }

    if (!kDebugMode) {
      final exeDir = File(Platform.resolvedExecutable).parent.path;
      final pinnedPath =
          '$exeDir${Platform.pathSeparator}adsinkdns_bridge.dll';
      return ffi.DynamicLibrary.open(pinnedPath);
    }

    final candidates = <String>[
      if (Platform.environment['ADSINKDNS_BRIDGE_DLL'] != null)
        Platform.environment['ADSINKDNS_BRIDGE_DLL']!,
      'adsinkdns_bridge.dll',
      '../target/release/adsinkdns_bridge.dll',
      '../target/debug/adsinkdns_bridge.dll',
      '../../target/release/adsinkdns_bridge.dll',
      '../../target/debug/adsinkdns_bridge.dll',
      'adsinkdns/target/release/adsinkdns_bridge.dll',
      'adsinkdns/target/debug/adsinkdns_bridge.dll',
    ];

    for (final candidate in candidates) {
      final f = File(candidate);
      if (f.existsSync()) {
        return ffi.DynamicLibrary.open(f.absolute.path);
      }
    }

    return ffi.DynamicLibrary.open('adsinkdns_bridge.dll');
  }

  Object? callJson(String action, Map<String, Object?> args) {
    ensureInitialized();
    final callFn = _jsonCall!;
    final freeFn = _freeBuf!;

    final actionBytes = utf8.encode(action);
    final argsBytes = utf8.encode(jsonEncode(args));

    final actionPtr = calloc<ffi.Uint8>(actionBytes.length + 1);
    final argsPtr = calloc<ffi.Uint8>(argsBytes.length + 1);
    final outLenPtr = calloc<ffi.Uint32>(1);

    try {
      actionPtr.asTypedList(actionBytes.length).setAll(0, actionBytes);
      argsPtr.asTypedList(argsBytes.length).setAll(0, argsBytes);
      outLenPtr.value = 0;

      final resPtr = callFn(
        actionPtr,
        actionBytes.length,
        argsPtr,
        argsBytes.length,
        outLenPtr,
      );

      final outLen = outLenPtr.value;
      if (resPtr == ffi.nullptr || outLen == 0) {
        throw const BridgeException(
          code: 'Internal',
          message: 'Empty response from adsinkdns_ffi_json_call',
        );
      }

      String responseJson;
      try {
        final slice = resPtr.asTypedList(outLen);
        responseJson = utf8.decode(slice, allowMalformed: true);
      } finally {
        freeFn(resPtr, outLen);
      }

      final envelope = jsonDecode(responseJson) as Map<String, dynamic>;
      final ok = envelope['ok'] == true;
      if (!ok) {
        final kind = (envelope['error_kind'] ?? 'Internal').toString();
        final errText = (envelope['error'] ?? 'Unknown bridge error').toString();
        throw BridgeException(code: kind, message: errText);
      }
      return envelope['data'];
    } finally {
      calloc.free(actionPtr);
      calloc.free(argsPtr);
      calloc.free(outLenPtr);
    }
  }
}
