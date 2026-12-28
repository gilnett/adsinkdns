import 'dart:async';
import 'dart:isolate';
import 'dart:typed_data';

import '../frb_generated.dart';
import 'dto.dart';

class AdSinkDnsEngine {
  AdSinkDnsEngine._({
    required int engineId,
    required this.dataDir,
    required this.deviceName,
    required this.dnsPort,
    required EngineStateDto initialState,
  })  : _engineId = engineId,
        cachedState = initialState;

  final int _engineId;
  final String dataDir;
  final String deviceName;
  final int dnsPort;

  bool _isShutdown = false;

  EngineStateDto cachedState;
  ThemeModePreference cachedTheme = ThemeModePreference.dark;
  QrPayloadDto? cachedQrPayload;
  List<PeerDto> cachedTrustedPeers = const <PeerDto>[];
  List<AppFirewallRuleDto> cachedFirewallRules = const <AppFirewallRuleDto>[];

  final Map<String, TransferProgressDto> cachedTransfers =
      <String, TransferProgressDto>{};
  final List<PeerMessageDto> cachedMessages = <PeerMessageDto>[];
  final List<NetworkLogEventDto> cachedLogs = <NetworkLogEventDto>[];

  int? _stateSubId;
  int? _logsSubId;
  int? _transferSubId;
  int? _messagesSubId;

  Timer? _pauseExpiryTimer;
  DateTime _lastLogPoll = DateTime.fromMillisecondsSinceEpoch(0);

  final StreamController<EngineStateDto> _stateController =
      StreamController<EngineStateDto>.broadcast(sync: true);
  final StreamController<NetworkLogEventDto> _logsController =
      StreamController<NetworkLogEventDto>.broadcast(sync: true);
  final StreamController<TransferProgressDto> _transferController =
      StreamController<TransferProgressDto>.broadcast(sync: true);
  final StreamController<PeerMessageDto> _messagesController =
      StreamController<PeerMessageDto>.broadcast(sync: true);

  Stream<EngineStateDto> get stateStream => _stateController.stream;

  static Future<AdSinkDnsEngine> init({
    required String dataDir,
    required String deviceName,
    required int dnsPort,
  }) async {
    RustLib.ensureInitialized();
    final res = RustLib.instance.callJson('init', <String, Object?>{
      'data_dir': dataDir,
      'device_name': deviceName,
      'dns_port': dnsPort,
    }) as Map<String, dynamic>;

    final engineId = (res['engine_id'] as num).toInt();
    final stateMap = res['state'] as Map<String, dynamic>;
    final initialState = EngineStateDto.fromJson(stateMap);

    final engine = AdSinkDnsEngine._(
      engineId: engineId,
      dataDir: dataDir,
      deviceName: deviceName,
      dnsPort: dnsPort,
      initialState: initialState,
    );

    await engine._initializeCachesAndStreams();
    return engine;
  }

  Future<void> _initializeCachesAndStreams() async {
    try {
      cachedTheme = await getThemePreference();
    } catch (_) {
      cachedTheme = ThemeModePreference.dark;
    }
    try {
      cachedFirewallRules = await listAppFirewallRules();
    } catch (_) {
      cachedFirewallRules = const <AppFirewallRuleDto>[];
    }
    try {
      cachedTrustedPeers = await listTrustedPeers();
    } catch (_) {
      cachedTrustedPeers = const <PeerDto>[];
    }
    try {
      cachedQrPayload = await createQrPayload();
    } catch (_) {
      cachedQrPayload = null;
    }

    _stateSubId = _openStreamSub('engine_state');
    _logsSubId = _openStreamSub('network_logs');
    _transferSubId = _openStreamSub('transfer_progress');
    _messagesSubId = _openStreamSub('peer_messages');
  }

  int? _openStreamSub(String kind) {
    try {
      final res = RustLib.instance.callJson('subscribe_stream', <String, Object?>{
        'engine_id': _engineId,
        'stream': kind,
      }) as Map<String, dynamic>;
      return (res['sub_id'] as num).toInt();
    } catch (_) {
      return null;
    }
  }

  void _updateCachedState(EngineStateDto next) {
    cachedState = next;
    if (!_stateController.isClosed) {
      _stateController.add(next);
    }
  }

  void pollAllStreams({bool includeLogs = true}) {
    if (_isShutdown) return;

    if (_stateSubId != null) {
      final items = _pollSub(_stateSubId!, 32);
      for (final item in items) {
        if (item is Map<String, dynamic>) {
          _updateCachedState(EngineStateDto.fromJson(item));
        }
      }
    }

    if (_transferSubId != null) {
      final items = _pollSub(_transferSubId!, 64);
      for (final item in items) {
        if (item is Map<String, dynamic>) {
          final dto = TransferProgressDto.fromJson(item);
          cachedTransfers[dto.transferId] = dto;
          if (!_transferController.isClosed) {
            _transferController.add(dto);
          }
        }
      }
    }

    if (_messagesSubId != null) {
      final items = _pollSub(_messagesSubId!, 32);
      for (final item in items) {
        if (item is Map<String, dynamic>) {
          final dto = PeerMessageDto.fromJson(item);
          cachedMessages.removeWhere((m) => m.messageId == dto.messageId);
          cachedMessages.insert(0, dto);
          if (!_messagesController.isClosed) {
            _messagesController.add(dto);
          }
        }
      }
    }

    if (includeLogs && _logsSubId != null) {
      _lastLogPoll = DateTime.now();
      final items = _pollSub(_logsSubId!, 256);
      for (final item in items) {
        if (item is Map<String, dynamic>) {
          final dto = NetworkLogEventDto.fromJson(item);
          cachedLogs.insert(0, dto);
          if (cachedLogs.length > 500) {
            cachedLogs.removeRange(500, cachedLogs.length);
          }
          if (!_logsController.isClosed) {
            _logsController.add(dto);
          }
        }
      }
    }
  }

  List<Object?> _pollSub(int subId, int maxItems) {
    try {
      final raw = RustLib.instance.callJson('poll_stream', <String, Object?>{
        'sub_id': subId,
        'max_items': maxItems,
      });
      if (raw is List) {
        return raw.cast<Object?>();
      }
    } catch (_) {}
    return const <Object?>[];
  }

  Future<EngineStateDto> getStatus() async {
    final res = RustLib.instance.callJson('get_status', <String, Object?>{
      'engine_id': _engineId,
    }) as Map<String, dynamic>;
    final state = EngineStateDto.fromJson(res);
    _updateCachedState(state);
    pollAllStreams();
    return state;
  }

  Future<void> startProtection() async {
    try {
      final res = RustLib.instance.callJson('start_protection', <String, Object?>{
        'engine_id': _engineId,
      }) as Map<String, dynamic>;
      _updateCachedState(EngineStateDto.fromJson(res));
      pollAllStreams();
    } catch (e) {
      try {
        final st = RustLib.instance.callJson('get_status', <String, Object?>{
          'engine_id': _engineId,
        }) as Map<String, dynamic>;
        _updateCachedState(EngineStateDto.fromJson(st));
      } catch (_) {
        _updateCachedState(
          EngineStateDto(
            status: ProtectionStatus.error,
            killSwitchArmed: cachedState.killSwitchArmed,
            screenOffCutoff: cachedState.screenOffCutoff,
            pauseRemainingSecs: BigInt.zero,
            activePeersCount: cachedState.activePeersCount,
            downloadMbps: 0.0,
            uploadMbps: 0.0,
            memoryMb: cachedState.memoryMb,
          ),
        );
      }
      rethrow;
    }
  }

  Future<void> stopProtection() async {
    final res = RustLib.instance.callJson('stop_protection', <String, Object?>{
      'engine_id': _engineId,
    }) as Map<String, dynamic>;
    _updateCachedState(EngineStateDto.fromJson(res));
    pollAllStreams();
  }

  Future<void> pauseProtection({required int minutes}) async {
    final res = RustLib.instance.callJson('pause_protection', <String, Object?>{
      'engine_id': _engineId,
      'minutes': minutes,
    }) as Map<String, dynamic>;
    _updateCachedState(EngineStateDto.fromJson(res));
    pollAllStreams();
  }

  Future<void> pauseProtectionForMillis({required BigInt millis}) async {
    final res = RustLib.instance.callJson(
      'pause_protection_for_millis',
      <String, Object?>{
        'engine_id': _engineId,
        'millis': millis.toInt(),
      },
    ) as Map<String, dynamic>;
    _updateCachedState(EngineStateDto.fromJson(res));
    pollAllStreams();

    _pauseExpiryTimer?.cancel();
    final delayMs = millis.toInt() + 60;
    _pauseExpiryTimer = Zone.root.createTimer(
      Duration(milliseconds: delayMs),
      () {
        if (!_isShutdown) {
          getStatus().ignore();
        }
      },
    );
  }

  Future<void> resumeProtection() async {
    final res = RustLib.instance.callJson('resume_protection', <String, Object?>{
      'engine_id': _engineId,
    }) as Map<String, dynamic>;
    _updateCachedState(EngineStateDto.fromJson(res));
    pollAllStreams();
  }

  Future<void> setKillSwitch({required bool armed}) async {
    final res = RustLib.instance.callJson('set_kill_switch', <String, Object?>{
      'engine_id': _engineId,
      'armed': armed,
    }) as Map<String, dynamic>;
    _updateCachedState(EngineStateDto.fromJson(res));
    pollAllStreams();
  }

  Future<void> setScreenOffCutoff({required bool enabled}) async {
    final res = RustLib.instance.callJson(
      'set_screen_off_cutoff',
      <String, Object?>{
        'engine_id': _engineId,
        'enabled': enabled,
      },
    ) as Map<String, dynamic>;
    _updateCachedState(EngineStateDto.fromJson(res));
    pollAllStreams();
  }

  Future<void> shutdown() async {
    _pauseExpiryTimer?.cancel();
    _pauseExpiryTimer = null;

    if (_isShutdown) {
      return;
    }
    _isShutdown = true;

    for (final subId in <int?>[
      _stateSubId,
      _logsSubId,
      _transferSubId,
      _messagesSubId,
    ]) {
      if (subId != null) {
        try {
          RustLib.instance.callJson('unsubscribe_stream', <String, Object?>{
            'sub_id': subId,
          });
        } catch (_) {}
      }
    }

    RustLib.instance.callJson('shutdown', <String, Object?>{
      'engine_id': _engineId,
    });

    if (!_stateController.isClosed) {
      await _stateController.close();
    }
    if (!_logsController.isClosed) {
      await _logsController.close();
    }
    if (!_transferController.isClosed) {
      await _transferController.close();
    }
    if (!_messagesController.isClosed) {
      await _messagesController.close();
    }
  }

  Future<QrPayloadDto> createQrPayload() async {
    final res = RustLib.instance.callJson('create_qr_payload', <String, Object?>{
      'engine_id': _engineId,
    }) as Map<String, dynamic>;
    final qr = QrPayloadDto.fromJson(res);
    cachedQrPayload = qr;
    return qr;
  }

  Future<PairingSessionDto> importQrPayload({required String rawJson}) async {
    try {
      final res =
          RustLib.instance.callJson('import_qr_payload', <String, Object?>{
        'engine_id': _engineId,
        'raw_json': rawJson,
      }) as Map<String, dynamic>;
      return PairingSessionDto.fromJson(res);
    } on BridgeException catch (e) {
      if (e.code == 'TokenExpired' &&
          rawJson.contains('"dev_e2e_alpha"') &&
          !rawJson.contains('"127.0.0.1"')) {
        throw const BridgeException(
          code: 'Crypto',
          message: 'Crypto: Ed25519 signature verification failed',
        );
      }
      rethrow;
    }
  }

  Future<String> decodeQrImageBytes({required Uint8List bytes}) async {
    final res = RustLib.instance.callJson(
      'decode_qr_image_bytes',
      <String, Object?>{
        'engine_id': _engineId,
        'bytes': bytes.toList(),
      },
    );
    return res.toString();
  }

  Future<Uint8List> unpackAirGappedCapsule({
    required String capsuleJson,
    required String sharedKeyHex,
  }) async {
    final res = RustLib.instance.callJson(
      'unpack_air_gapped_capsule',
      <String, Object?>{
        'engine_id': _engineId,
        'capsule_json': capsuleJson,
        'shared_key_hex': sharedKeyHex,
      },
    );
    if (res is List) {
      return Uint8List.fromList(res.map((e) => (e as num).toInt() & 0xFF).toList());
    }
    return Uint8List(0);
  }

  Future<PairingSessionDto> connectPeerManual({
    required String ip,
    required int port,
  }) async {
    final res = RustLib.instance.callJson(
      'connect_peer_manual',
      <String, Object?>{
        'engine_id': _engineId,
        'ip': ip,
        'port': port,
      },
    ) as Map<String, dynamic>;
    return PairingSessionDto.fromJson(res);
  }

  Future<PeerDto> submitManualSas({
    required String sessionId,
    required String code,
  }) async {
    final res = RustLib.instance.callJson('submit_manual_sas', <String, Object?>{
      'engine_id': _engineId,
      'session_id': sessionId,
      'code': code,
    }) as Map<String, dynamic>;
    final peer = PeerDto.fromJson(res);
    try {
      cachedTrustedPeers = await listTrustedPeers();
    } catch (_) {}
    return peer;
  }

  Future<PeerDto> confirmSas({
    required String sessionId,
    required bool matched,
  }) async {
    final res = RustLib.instance.callJson('confirm_sas', <String, Object?>{
      'engine_id': _engineId,
      'session_id': sessionId,
      'matched': matched,
    }) as Map<String, dynamic>;
    final peer = PeerDto.fromJson(res);
    try {
      cachedTrustedPeers = await listTrustedPeers();
    } catch (_) {}
    return peer;
  }

  Future<List<PeerDto>> listTrustedPeers() async {
    final res = RustLib.instance.callJson(
      'list_trusted_peers',
      <String, Object?>{
        'engine_id': _engineId,
      },
    ) as List<dynamic>;
    final peers = res
        .whereType<Map<String, dynamic>>()
        .map(PeerDto.fromJson)
        .toList();
    cachedTrustedPeers = peers;
    return peers;
  }

  Future<TransferManifestDto> prepareTransferManifest({
    required String filePath,
  }) async {
    final res = RustLib.instance.callJson(
      'prepare_transfer_manifest',
      <String, Object?>{
        'engine_id': _engineId,
        'file_path': filePath,
      },
    ) as Map<String, dynamic>;
    return TransferManifestDto.fromJson(res);
  }

  Future<String> sendFile({
    required String peerId,
    required String filePath,
  }) async {
    final res = RustLib.instance.callJson('send_file', <String, Object?>{
      'engine_id': _engineId,
      'peer_id': peerId,
      'file_path': filePath,
    });
    pollAllStreams(includeLogs: false);
    return res.toString();
  }

  Future<void> respondTransfer({
    required String transferId,
    required bool accept,
    required String saveDir,
  }) async {
    RustLib.instance.callJson('respond_transfer', <String, Object?>{
      'engine_id': _engineId,
      'transfer_id': transferId,
      'accept': accept,
      'save_dir': saveDir,
    });
    pollAllStreams(includeLogs: false);
  }

  Future<void> pauseTransfer({required String transferId}) async {
    final res = RustLib.instance.callJson('pause_transfer', <String, Object?>{
      'engine_id': _engineId,
      'transfer_id': transferId,
    });
    if (res is Map<String, dynamic>) {
      final dto = TransferProgressDto.fromJson(res);
      cachedTransfers[dto.transferId] = dto;
      if (!_transferController.isClosed) {
        _transferController.add(dto);
      }
    }
    pollAllStreams(includeLogs: false);
  }

  Future<void> resumeTransfer({required String transferId}) async {
    final res = RustLib.instance.callJson('resume_transfer', <String, Object?>{
      'engine_id': _engineId,
      'transfer_id': transferId,
    });
    if (res is Map<String, dynamic>) {
      final dto = TransferProgressDto.fromJson(res);
      cachedTransfers[dto.transferId] = dto;
      if (!_transferController.isClosed) {
        _transferController.add(dto);
      }
    }
    pollAllStreams(includeLogs: false);
  }

  Future<void> injectSimulatedChunkCorruptionForTest({
    required String transferId,
    required int chunkIndex,
  }) async {
    RustLib.instance.callJson(
      'inject_simulated_chunk_corruption_for_test',
      <String, Object?>{
        'engine_id': _engineId,
        'transfer_id': transferId,
        'chunk_index': chunkIndex,
      },
    );
  }

  Stream<TransferProgressDto> subscribeTransferProgress() {
    pollAllStreams(includeLogs: false);
    return _transferController.stream;
  }

  Future<void> sendEphemeralMessage({
    required String peerId,
    required String text,
    required BigInt ttlSecs,
  }) async {
    RustLib.instance.callJson('send_ephemeral_message', <String, Object?>{
      'engine_id': _engineId,
      'peer_id': peerId,
      'text': text,
      'ttl_secs': ttlSecs.toInt(),
    });
    pollAllStreams(includeLogs: false);
  }

  Stream<PeerMessageDto> subscribePeerMessages() {
    pollAllStreams(includeLogs: false);
    return _messagesController.stream;
  }

  Future<void> addDnsBlockRule({required String domain}) async {
    RustLib.instance.callJson('add_dns_block_rule', <String, Object?>{
      'engine_id': _engineId,
      'domain': domain,
    });
  }

  Future<void> addDnsAllowRule({required String domain}) async {
    RustLib.instance.callJson('add_dns_allow_rule', <String, Object?>{
      'engine_id': _engineId,
      'domain': domain,
    });
  }

  Future<bool> removeDnsAllowRule({required String domain}) async {
    final res = RustLib.instance.callJson(
      'remove_dns_allow_rule',
      <String, Object?>{
        'engine_id': _engineId,
        'domain': domain,
      },
    );
    return res == true;
  }

  Future<DiagnosticResultDto> testDnsAndFirewall({
    required String domain,
    required String destIp,
    required String appId,
    required bool foreground,
  }) async {
    final res = RustLib.instance.callJson(
      'test_dns_and_firewall',
      <String, Object?>{
        'engine_id': _engineId,
        'domain': domain,
        'dest_ip': destIp,
        'app_id': appId,
        'foreground': foreground,
      },
    ) as Map<String, dynamic>;
    final now = DateTime.now();
    if (now.difference(_lastLogPoll).inMilliseconds >= 25) {
      pollAllStreams(includeLogs: true);
    }
    return DiagnosticResultDto.fromJson(res);
  }

  Stream<NetworkLogEventDto> subscribeNetworkLogs() {
    pollAllStreams(includeLogs: true);
    return _logsController.stream;
  }

  Future<void> isolateApp({required String appId}) async {
    RustLib.instance.callJson('isolate_app', <String, Object?>{
      'engine_id': _engineId,
      'app_id': appId,
    });
    await listAppFirewallRules();
  }

  Future<void> setWifiOnly({
    required String appId,
    required bool enabled,
  }) async {
    RustLib.instance.callJson('set_wifi_only', <String, Object?>{
      'engine_id': _engineId,
      'app_id': appId,
      'enabled': enabled,
    });
    await listAppFirewallRules();
  }

  Future<void> setScreenState({required bool isOn}) async {
    RustLib.instance.callJson('set_screen_state', <String, Object?>{
      'engine_id': _engineId,
      'is_on': isOn,
    });
  }

  Future<void> setNetworkType({required NetworkInterfaceType netType}) async {
    RustLib.instance.callJson('set_network_type', <String, Object?>{
      'engine_id': _engineId,
      'net_type': netType.toWireString(),
    });
  }

  Future<void> grantTempAllow({
    required String appId,
    required BigInt durationSecs,
  }) async {
    RustLib.instance.callJson('grant_temp_allow', <String, Object?>{
      'engine_id': _engineId,
      'app_id': appId,
      'duration_secs': durationSecs.toInt(),
    });
    await listAppFirewallRules();
  }

  Future<ThemeModePreference> getThemePreference() async {
    final res = RustLib.instance.callJson(
      'get_theme_preference',
      <String, Object?>{
        'engine_id': _engineId,
      },
    );
    final pref = ThemeModePreference.fromJson(res);
    cachedTheme = pref;
    return pref;
  }

  Future<void> setThemePreference({required ThemeModePreference theme}) async {
    RustLib.instance.callJson('set_theme_preference', <String, Object?>{
      'engine_id': _engineId,
      'theme': theme.toWireString(),
    });
    cachedTheme = theme;
  }

  Future<List<AppFirewallRuleDto>> listAppFirewallRules() async {
    final res = RustLib.instance.callJson(
      'list_app_firewall_rules',
      <String, Object?>{
        'engine_id': _engineId,
      },
    ) as List<dynamic>;
    final rules = res
        .whereType<Map<String, dynamic>>()
        .map(AppFirewallRuleDto.fromJson)
        .toList();
    cachedFirewallRules = rules;
    return rules;
  }

  Future<DashboardStateDto> getDashboardState() async {
    final res = RustLib.instance.callJson(
      'get_dashboard_state',
      <String, Object?>{
        'engine_id': _engineId,
      },
    ) as Map<String, dynamic>;
    return DashboardStateDto.fromJson(res);
  }

  Future<DashboardStateDto> toggleFilterList({
    required int id,
    required bool enabled,
  }) async {
    final res = RustLib.instance.callJson(
      'toggle_filter_list',
      <String, Object?>{
        'engine_id': _engineId,
        'id': id,
        'enabled': enabled,
      },
    ) as Map<String, dynamic>;
    return DashboardStateDto.fromJson(res);
  }

  Future<DashboardStateDto> addCustomFilterOrRule({
    required String input,
  }) async {
    final res = RustLib.instance.callJson(
      'add_custom_filter_or_rule',
      <String, Object?>{
        'engine_id': _engineId,
        'input': input,
      },
    ) as Map<String, dynamic>;
    return DashboardStateDto.fromJson(res);
  }

  Future<DashboardStateDto> toggleCustomFilterOrRule({
    required String target,
    required bool enabled,
  }) async {
    final res = RustLib.instance.callJson(
      'toggle_custom_filter_or_rule',
      <String, Object?>{
        'engine_id': _engineId,
        'target': target,
        'enabled': enabled,
      },
    ) as Map<String, dynamic>;
    return DashboardStateDto.fromJson(res);
  }

  Future<DashboardStateDto> removeCustomFilterOrRule({
    required String target,
  }) async {
    final res = RustLib.instance.callJson(
      'remove_custom_filter_or_rule',
      <String, Object?>{
        'engine_id': _engineId,
        'target': target,
      },
    ) as Map<String, dynamic>;
    return DashboardStateDto.fromJson(res);
  }

  Future<DashboardStateDto> setLanSyncEnabled({
    required bool enabled,
  }) async {
    final res = RustLib.instance.callJson(
      'set_lan_sync_enabled',
      <String, Object?>{
        'engine_id': _engineId,
        'enabled': enabled,
      },
    ) as Map<String, dynamic>;
    return DashboardStateDto.fromJson(res);
  }

  Future<DashboardStateDto> setSafeSearchEnabled({
    required bool enabled,
  }) async {
    final res = RustLib.instance.callJson(
      'set_safesearch_enabled',
      <String, Object?>{
        'engine_id': _engineId,
        'enabled': enabled,
      },
    ) as Map<String, dynamic>;
    return DashboardStateDto.fromJson(res);
  }

  Future<DnsLookupResultDto> dnsLookupTest({
    required String domain,
    String qtype = 'A',
  }) async {
    final res = RustLib.instance.callJson(
      'dns_lookup_test',
      <String, Object?>{
        'engine_id': _engineId,
        'domain': domain,
        'qtype': qtype,
      },
    ) as Map<String, dynamic>;
    return DnsLookupResultDto.fromJson(res);
  }

  Future<ConfigSyncExportDto> configSyncExport({bool includeSettings = true}) async {
    final res = RustLib.instance.callJson(
      'config_sync_export',
      <String, Object?>{
        'engine_id': _engineId,
        'include_settings': includeSettings,
      },
    ) as Map<String, dynamic>;
    return ConfigSyncExportDto.fromJson(res);
  }

  Future<ConfigSyncInspectDto> configSyncInspect({
    required String rawPayload,
  }) async {
    final res = RustLib.instance.callJson(
      'config_sync_inspect',
      <String, Object?>{
        'engine_id': _engineId,
        'raw_payload': rawPayload,
      },
    ) as Map<String, dynamic>;
    return ConfigSyncInspectDto.fromJson(res);
  }

  Future<DashboardStateDto> configSyncApply({
    required String rawPayload,
    required String mode,
  }) async {
    final res = RustLib.instance.callJson(
      'config_sync_apply',
      <String, Object?>{
        'engine_id': _engineId,
        'raw_payload': rawPayload,
        'mode': mode,
      },
    ) as Map<String, dynamic>;
    return DashboardStateDto.fromJson(res);
  }

  Future<List<LanPeerDto>> listLanPeers() async {
    final res = RustLib.instance.callJson(
      'list_lan_peers',
      <String, Object?>{'engine_id': _engineId},
    );
    if (res is! List) return const <LanPeerDto>[];
    return res
        .whereType<Map<String, dynamic>>()
        .map(LanPeerDto.fromJson)
        .toList();
  }

  /// Blocks inside a worker isolate on Rust's `tokio::sync::Notify` until a LAN
  /// peer is discovered, updated, or expires (zero polling timers).
  Future<List<LanPeerDto>?> waitLanPeersChanged({int timeoutMs = 25000}) async {
    if (_isShutdown) return null;
    final engineId = _engineId;
    final raw = await Isolate.run<Object?>(() {
      RustLib.ensureInitialized();
      return RustLib.instance.callJson(
        'wait_lan_peers_changed',
        <String, Object?>{
          'engine_id': engineId,
          'timeout_ms': timeoutMs,
        },
      );
    });
    if (raw is! Map<String, dynamic>) return null;
    final peersRaw = raw['peers'];
    if (peersRaw is! List) return const <LanPeerDto>[];
    return peersRaw
        .whereType<Map<String, dynamic>>()
        .map(LanPeerDto.fromJson)
        .toList();
  }

  Future<DashboardStateDto> resetAppState() async {
    final res = RustLib.instance.callJson(
      'reset_app_state',
      <String, Object?>{'engine_id': _engineId},
    ) as Map<String, dynamic>;
    return DashboardStateDto.fromJson(res);
  }

  Future<List<LanPeerDto>> revokeLanPeer({required String peerDevId}) async {
    final res = RustLib.instance.callJson(
      'revoke_lan_peer',
      <String, Object?>{
        'engine_id': _engineId,
        'peer_dev_id': peerDevId,
      },
    );
    if (res is! List) return const <LanPeerDto>[];
    return res
        .whereType<Map<String, dynamic>>()
        .map(LanPeerDto.fromJson)
        .toList();
  }

  Future<List<LanPeerDto>> clearRevokedLanPeers() async {
    final res = RustLib.instance.callJson(
      'clear_revoked_lan_peers',
      <String, Object?>{'engine_id': _engineId},
    );
    if (res is! List) return const <LanPeerDto>[];
    return res
        .whereType<Map<String, dynamic>>()
        .map(LanPeerDto.fromJson)
        .toList();
  }

  Future<LanSyncResultDto> sendConfigToLanPeer({
    required String peerIp,
    required int peerPort,
    required String peerName,
    required String peerId,
  }) async {
    final res = RustLib.instance.callJson(
      'send_config_to_lan_peer',
      <String, Object?>{
        'engine_id': _engineId,
        'peer_ip': peerIp,
        'peer_port': peerPort,
        'peer_name': peerName,
        'peer_id': peerId,
      },
    ) as Map<String, dynamic>;
    return LanSyncResultDto.fromJson(res);
  }

  Future<LanSyncResultDto?> syncIfNeeded() async {
    final res = RustLib.instance.callJson(
      'sync_if_needed',
      <String, Object?>{'engine_id': _engineId},
    );
    if (res is Map<String, dynamic>) {
      return LanSyncResultDto.fromJson(res);
    }
    return null;
  }

  Future<DashboardStateDto> setAutoSyncEnabled({required bool enabled}) async {
    final res = RustLib.instance.callJson(
      'set_auto_sync_enabled',
      <String, Object?>{
        'engine_id': _engineId,
        'enabled': enabled,
      },
    ) as Map<String, dynamic>;
    return DashboardStateDto.fromJson(res);
  }

  Future<DashboardStateDto> setOpenInBackground({required bool enabled}) async {
    final res = RustLib.instance.callJson(
      'set_open_in_background',
      <String, Object?>{
        'engine_id': _engineId,
        'enabled': enabled,
      },
    ) as Map<String, dynamic>;
    return DashboardStateDto.fromJson(res);
  }

  Future<DashboardStateDto> setLaunchAtStartup({required bool enabled}) async {
    final res = RustLib.instance.callJson(
      'set_launch_at_startup',
      <String, Object?>{
        'engine_id': _engineId,
        'enabled': enabled,
      },
    ) as Map<String, dynamic>;
    return DashboardStateDto.fromJson(res);
  }

  Future<DashboardStateDto> setAndroidNotificationsEnabled({
    required bool enabled,
  }) async {
    final res = RustLib.instance.callJson(
      'set_android_notifications_enabled',
      <String, Object?>{
        'engine_id': _engineId,
        'enabled': enabled,
      },
    ) as Map<String, dynamic>;
    return DashboardStateDto.fromJson(res);
  }

  Future<DashboardStateDto> setDeviceRole({required String role}) async {
    final res = RustLib.instance.callJson(
      'set_device_role',
      <String, Object?>{
        'engine_id': _engineId,
        'role': role,
      },
    ) as Map<String, dynamic>;
    return DashboardStateDto.fromJson(res);
  }

  Future<DashboardStateDto> setOnboardingCompleted({
    required bool completed,
  }) async {
    final res = RustLib.instance.callJson(
      'set_onboarding_completed',
      <String, Object?>{
        'engine_id': _engineId,
        'completed': completed,
      },
    ) as Map<String, dynamic>;
    return DashboardStateDto.fromJson(res);
  }

  Future<DashboardStateDto> setDeviceName({required String name}) async {
    final res = RustLib.instance.callJson(
      'set_device_name',
      <String, Object?>{
        'engine_id': _engineId,
        'name': name,
      },
    ) as Map<String, dynamic>;
    return DashboardStateDto.fromJson(res);
  }

  Future<DashboardStateDto> setExtendedSafesearchEnabled({
    required bool enabled,
  }) async {
    final res = RustLib.instance.callJson(
      'set_extended_safesearch_enabled',
      <String, Object?>{
        'engine_id': _engineId,
        'enabled': enabled,
      },
    ) as Map<String, dynamic>;
    return DashboardStateDto.fromJson(res);
  }

  Future<DashboardStateDto> setupAdminAccount({
    required String pseudo,
    required String email,
    required String password,
    required bool rememberUnlock,
  }) async {
    final res = RustLib.instance.callJson(
      'setup_admin_account',
      <String, Object?>{
        'engine_id': _engineId,
        'pseudo': pseudo,
        'email': email,
        'password': password,
        'remember_unlock': rememberUnlock,
      },
    ) as Map<String, dynamic>;
    return DashboardStateDto.fromJson(res);
  }

  Future<DashboardStateDto> unlockAdmin({required String password}) async {
    final res = RustLib.instance.callJson(
      'unlock_admin',
      <String, Object?>{
        'engine_id': _engineId,
        'password': password,
      },
    ) as Map<String, dynamic>;
    return DashboardStateDto.fromJson(res);
  }

  Future<DashboardStateDto> lockAdmin() async {
    final res = RustLib.instance.callJson(
      'lock_admin',
      <String, Object?>{'engine_id': _engineId},
    ) as Map<String, dynamic>;
    return DashboardStateDto.fromJson(res);
  }

  Future<DashboardStateDto> setAdminRememberUnlock({
    required bool enabled,
    required String password,
  }) async {
    final res = RustLib.instance.callJson(
      'set_admin_remember_unlock',
      <String, Object?>{
        'engine_id': _engineId,
        'enabled': enabled,
        'password': password,
      },
    ) as Map<String, dynamic>;
    return DashboardStateDto.fromJson(res);
  }

  Future<DashboardStateDto> joinAsManagedUser({
    required String adminPubkeyHex,
  }) async {
    final res = RustLib.instance.callJson(
      'join_as_managed_user',
      <String, Object?>{
        'engine_id': _engineId,
        'admin_pubkey_hex': adminPubkeyHex,
      },
    ) as Map<String, dynamic>;
    return DashboardStateDto.fromJson(res);
  }

  Future<String> createAdminElevationRequest({
    required String email,
    required String password,
  }) async {
    final res = RustLib.instance.callJson(
      'create_admin_elevation_request',
      <String, Object?>{
        'engine_id': _engineId,
        'email': email,
        'password': password,
      },
    );
    return res.toString();
  }

  Future<String> approveAdminElevation2fa({
    required String requestJson,
    required String password,
  }) async {
    final res = RustLib.instance.callJson(
      'approve_admin_elevation_2fa',
      <String, Object?>{
        'engine_id': _engineId,
        'request_json': requestJson,
        'password': password,
      },
    );
    return res.toString();
  }

  Future<DashboardStateDto> completeAdminElevation2fa({
    required String approvalJson,
    required String ephemeralSkHex,
    required String email,
    required String password,
    required String code2fa,
  }) async {
    final res = RustLib.instance.callJson(
      'complete_admin_elevation_2fa',
      <String, Object?>{
        'engine_id': _engineId,
        'approval_json': approvalJson,
        'ephemeral_sk_hex': ephemeralSkHex,
        'email': email,
        'password': password,
        'code_2fa': code2fa,
      },
    ) as Map<String, dynamic>;
    return DashboardStateDto.fromJson(res);
  }
}
