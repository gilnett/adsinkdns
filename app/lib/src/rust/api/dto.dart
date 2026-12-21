import 'dart:typed_data';

enum ProtectionStatus {
  idle,
  connecting,
  active,
  paused,
  error;

  static ProtectionStatus fromJson(Object? raw) {
    final s = (raw?.toString() ?? '').toLowerCase();
    if (s.contains('active')) return ProtectionStatus.active;
    if (s.contains('paused')) return ProtectionStatus.paused;
    if (s.contains('connecting')) return ProtectionStatus.connecting;
    if (s.contains('error')) return ProtectionStatus.error;
    return ProtectionStatus.idle;
  }

  String toWireString() {
    switch (this) {
      case ProtectionStatus.idle:
        return 'Idle';
      case ProtectionStatus.connecting:
        return 'Connecting';
      case ProtectionStatus.active:
        return 'Active';
      case ProtectionStatus.paused:
        return 'Paused';
      case ProtectionStatus.error:
        return 'Error';
    }
  }
}

enum ThemeModePreference {
  dark,
  light;

  static ThemeModePreference fromJson(Object? raw) {
    final s = (raw?.toString() ?? '').toLowerCase();
    if (s.contains('light')) return ThemeModePreference.light;
    return ThemeModePreference.dark;
  }

  String toWireString() {
    switch (this) {
      case ThemeModePreference.dark:
        return 'Dark';
      case ThemeModePreference.light:
        return 'Light';
    }
  }
}

enum NetworkInterfaceType {
  unmeteredWifi,
  meteredCellular;

  static NetworkInterfaceType fromJson(Object? raw) {
    final s = (raw?.toString() ?? '').toLowerCase();
    if (s.contains('meteredcellular') || s.contains('cellular')) {
      return NetworkInterfaceType.meteredCellular;
    }
    return NetworkInterfaceType.unmeteredWifi;
  }

  String toWireString() {
    switch (this) {
      case NetworkInterfaceType.unmeteredWifi:
        return 'UnmeteredWifi';
      case NetworkInterfaceType.meteredCellular:
        return 'MeteredCellular';
    }
  }
}

class BridgeException implements Exception {
  const BridgeException({
    required this.code,
    required this.message,
  });

  final String code;
  final String message;

  @override
  String toString() => 'BridgeError::$code($message)';
}

BigInt _parseBigInt(Object? raw) {
  if (raw == null) return BigInt.zero;
  if (raw is BigInt) return raw;
  if (raw is int) return BigInt.from(raw);
  if (raw is num) return BigInt.from(raw.toInt());
  return BigInt.tryParse(raw.toString()) ?? BigInt.zero;
}

int _parseInt(Object? raw, [int fallback = 0]) {
  if (raw == null) return fallback;
  if (raw is int) return raw;
  if (raw is num) return raw.toInt();
  return int.tryParse(raw.toString()) ?? fallback;
}

double _parseDouble(Object? raw, [double fallback = 0.0]) {
  if (raw == null) return fallback;
  if (raw is double) return raw;
  if (raw is num) return raw.toDouble();
  return double.tryParse(raw.toString()) ?? fallback;
}

bool _parseBool(Object? raw, [bool fallback = false]) {
  if (raw == null) return fallback;
  if (raw is bool) return raw;
  return raw.toString().toLowerCase() == 'true';
}

Uint8List _parseUint8List(Object? raw) {
  if (raw == null) return Uint8List(0);
  if (raw is Uint8List) return raw;
  if (raw is List) {
    return Uint8List.fromList(raw.map((e) => _parseInt(e) & 0xFF).toList());
  }
  return Uint8List(0);
}

class EngineStateDto {
  const EngineStateDto({
    required this.status,
    required this.killSwitchArmed,
    required this.screenOffCutoff,
    required this.pauseRemainingSecs,
    required this.activePeersCount,
    required this.downloadMbps,
    required this.uploadMbps,
    required this.memoryMb,
  });

  factory EngineStateDto.fromJson(Map<String, dynamic> json) {
    return EngineStateDto(
      status: ProtectionStatus.fromJson(json['status']),
      killSwitchArmed: _parseBool(json['kill_switch_armed'] ?? json['killSwitchArmed']),
      screenOffCutoff: _parseBool(json['screen_off_cutoff'] ?? json['screenOffCutoff']),
      pauseRemainingSecs: _parseBigInt(json['pause_remaining_secs'] ?? json['pauseRemainingSecs']),
      activePeersCount: _parseInt(json['active_peers_count'] ?? json['activePeersCount']),
      downloadMbps: _parseDouble(json['download_mbps'] ?? json['downloadMbps']),
      uploadMbps: _parseDouble(json['upload_mbps'] ?? json['uploadMbps']),
      memoryMb: _parseDouble(json['memory_mb'] ?? json['memoryMb'], 11.4),
    );
  }

  final ProtectionStatus status;
  final bool killSwitchArmed;
  final bool screenOffCutoff;
  final BigInt pauseRemainingSecs;
  final int activePeersCount;
  final double downloadMbps;
  final double uploadMbps;
  final double memoryMb;
}

class QrPayloadDto {
  const QrPayloadDto({
    required this.rawJson,
    required this.devId,
    required this.devName,
    required this.ip,
    required this.port,
    required this.pkHex,
    required this.expiresAtUnix,
  });

  factory QrPayloadDto.fromJson(Map<String, dynamic> json) {
    return QrPayloadDto(
      rawJson: (json['raw_json'] ?? json['rawJson'] ?? '').toString(),
      devId: (json['dev_id'] ?? json['devId'] ?? '').toString(),
      devName: (json['dev_name'] ?? json['devName'] ?? '').toString(),
      ip: (json['ip'] ?? '127.0.0.1').toString(),
      port: _parseInt(json['port']),
      pkHex: (json['pk_hex'] ?? json['pkHex'] ?? '').toString(),
      expiresAtUnix: _parseBigInt(json['expires_at_unix'] ?? json['expiresAtUnix']),
    );
  }

  final String rawJson;
  final String devId;
  final String devName;
  final String ip;
  final int port;
  final String pkHex;
  final BigInt expiresAtUnix;
}

class PairingSessionDto {
  const PairingSessionDto({
    required this.sessionId,
    required this.peerDevId,
    required this.peerDevName,
    required this.peerIp,
    required this.peerPort,
    required this.peerPkHex,
    required this.sasCode,
    required this.remainingAttempts,
  });

  factory PairingSessionDto.fromJson(Map<String, dynamic> json) {
    return PairingSessionDto(
      sessionId: (json['session_id'] ?? json['sessionId'] ?? '').toString(),
      peerDevId: (json['peer_dev_id'] ?? json['peerDevId'] ?? '').toString(),
      peerDevName: (json['peer_dev_name'] ?? json['peerDevName'] ?? '').toString(),
      peerIp: (json['peer_ip'] ?? json['peerIp'] ?? '127.0.0.1').toString(),
      peerPort: _parseInt(json['peer_port'] ?? json['peerPort']),
      peerPkHex: (json['peer_pk_hex'] ?? json['peerPkHex'] ?? '').toString(),
      sasCode: (json['sas_code'] ?? json['sasCode'] ?? '000-000').toString(),
      remainingAttempts: _parseInt(json['remaining_attempts'] ?? json['remainingAttempts'], 3),
    );
  }

  final String sessionId;
  final String peerDevId;
  final String peerDevName;
  final String peerIp;
  final int peerPort;
  final String peerPkHex;
  final String sasCode;
  final int remainingAttempts;
}

class PeerDto {
  const PeerDto({
    required this.devId,
    required this.devName,
    required this.ip,
    required this.port,
    required this.pkHex,
    required this.pairedAtUnix,
  });

  factory PeerDto.fromJson(Map<String, dynamic> json) {
    return PeerDto(
      devId: (json['dev_id'] ?? json['devId'] ?? '').toString(),
      devName: (json['dev_name'] ?? json['devName'] ?? '').toString(),
      ip: (json['ip'] ?? '127.0.0.1').toString(),
      port: _parseInt(json['port']),
      pkHex: (json['pk_hex'] ?? json['pkHex'] ?? '').toString(),
      pairedAtUnix: _parseBigInt(json['paired_at_unix'] ?? json['pairedAtUnix']),
    );
  }

  final String devId;
  final String devName;
  final String ip;
  final int port;
  final String pkHex;
  final BigInt pairedAtUnix;
}

class TransferManifestDto {
  const TransferManifestDto({
    required this.fileName,
    required this.totalSize,
    required this.chunkSize,
    required this.chunkCount,
    required this.rootHashHex,
  });

  factory TransferManifestDto.fromJson(Map<String, dynamic> json) {
    return TransferManifestDto(
      fileName: (json['file_name'] ?? json['fileName'] ?? '').toString(),
      totalSize: _parseBigInt(json['total_size'] ?? json['totalSize']),
      chunkSize: _parseInt(json['chunk_size'] ?? json['chunkSize']),
      chunkCount: _parseInt(json['chunk_count'] ?? json['chunkCount']),
      rootHashHex: (json['root_hash_hex'] ?? json['rootHashHex'] ?? '').toString(),
    );
  }

  final String fileName;
  final BigInt totalSize;
  final int chunkSize;
  final int chunkCount;
  final String rootHashHex;
}

class TransferProgressDto {
  const TransferProgressDto({
    required this.transferId,
    required this.fileName,
    required this.totalBytes,
    required this.transferredBytes,
    required this.chunkStatuses,
    required this.blake3Verified,
    required this.paused,
  });

  factory TransferProgressDto.fromJson(Map<String, dynamic> json) {
    return TransferProgressDto(
      transferId: (json['transfer_id'] ?? json['transferId'] ?? '').toString(),
      fileName: (json['file_name'] ?? json['fileName'] ?? '').toString(),
      totalBytes: _parseBigInt(json['total_bytes'] ?? json['totalBytes']),
      transferredBytes: _parseBigInt(json['transferred_bytes'] ?? json['transferredBytes']),
      chunkStatuses: _parseUint8List(json['chunk_statuses'] ?? json['chunkStatuses']),
      blake3Verified: _parseBool(json['blake3_verified'] ?? json['blake3Verified']),
      paused: _parseBool(json['paused']),
    );
  }

  final String transferId;
  final String fileName;
  final BigInt totalBytes;
  final BigInt transferredBytes;
  final Uint8List chunkStatuses;
  final bool blake3Verified;
  final bool paused;
}

class PeerMessageDto {
  const PeerMessageDto({
    required this.messageId,
    required this.senderDevId,
    required this.body,
    required this.createdAtUnix,
    required this.ttlSecs,
    required this.expiresAtUnix,
  });

  factory PeerMessageDto.fromJson(Map<String, dynamic> json) {
    return PeerMessageDto(
      messageId: (json['message_id'] ?? json['messageId'] ?? '').toString(),
      senderDevId: (json['sender_dev_id'] ?? json['senderDevId'] ?? '').toString(),
      body: (json['body'] ?? '').toString(),
      createdAtUnix: _parseBigInt(json['created_at_unix'] ?? json['createdAtUnix']),
      ttlSecs: _parseBigInt(json['ttl_secs'] ?? json['ttlSecs']),
      expiresAtUnix: _parseBigInt(json['expires_at_unix'] ?? json['expiresAtUnix']),
    );
  }

  final String messageId;
  final String senderDevId;
  final String body;
  final BigInt createdAtUnix;
  final BigInt ttlSecs;
  final BigInt expiresAtUnix;
}

class NetworkLogEventDto {
  const NetworkLogEventDto({
    required this.timestampMs,
    required this.appId,
    required this.domain,
    required this.destIp,
    required this.action,
    required this.reason,
    required this.droppedCount,
  });

  factory NetworkLogEventDto.fromJson(Map<String, dynamic> json) {
    return NetworkLogEventDto(
      timestampMs: _parseBigInt(json['timestamp_ms'] ?? json['timestampMs']),
      appId: (json['app_id'] ?? json['appId'] ?? '').toString(),
      domain: (json['domain'] ?? '').toString(),
      destIp: (json['dest_ip'] ?? json['destIp'] ?? '').toString(),
      action: (json['action'] ?? '').toString(),
      reason: (json['reason'] ?? '').toString(),
      droppedCount: _parseBigInt(json['dropped_count'] ?? json['droppedCount']),
    );
  }

  final BigInt timestampMs;
  final String appId;
  final String domain;
  final String destIp;
  final String action;
  final String reason;
  final BigInt droppedCount;
}

class DiagnosticResultDto {
  const DiagnosticResultDto({
    required this.dnsVerdict,
    required this.safesearchIp,
    required this.routeAction,
    required this.firewallVerdict,
    required this.reason,
  });

  factory DiagnosticResultDto.fromJson(Map<String, dynamic> json) {
    return DiagnosticResultDto(
      dnsVerdict: (json['dns_verdict'] ?? json['dnsVerdict'] ?? '').toString(),
      safesearchIp: (json['safesearch_ip'] ?? json['safesearchIp'] ?? '').toString(),
      routeAction: (json['route_action'] ?? json['routeAction'] ?? '').toString(),
      firewallVerdict: (json['firewall_verdict'] ?? json['firewallVerdict'] ?? '').toString(),
      reason: (json['reason'] ?? '').toString(),
    );
  }

  final String dnsVerdict;
  final String safesearchIp;
  final String routeAction;
  final String firewallVerdict;
  final String reason;
}

class AppFirewallRuleDto {
  const AppFirewallRuleDto({
    required this.appId,
    required this.appName,
    required this.isolated,
    required this.wifiOnly,
    required this.tempAllowRemainingSecs,
  });

  factory AppFirewallRuleDto.fromJson(Map<String, dynamic> json) {
    return AppFirewallRuleDto(
      appId: (json['app_id'] ?? json['appId'] ?? '').toString(),
      appName: (json['app_name'] ?? json['appName'] ?? '').toString(),
      isolated: _parseBool(json['isolated']),
      wifiOnly: _parseBool(json['wifi_only'] ?? json['wifiOnly']),
      tempAllowRemainingSecs:
          _parseBigInt(json['temp_allow_remaining_secs'] ?? json['tempAllowRemainingSecs']),
    );
  }

  final String appId;
  final String appName;
  final bool isolated;
  final bool wifiOnly;
  final BigInt tempAllowRemainingSecs;
}

class FilterCatalogEntryDto {
  const FilterCatalogEntryDto({
    required this.id,
    required this.name,
    required this.url,
    required this.rulesCount,
    required this.enabled,
  });

  factory FilterCatalogEntryDto.fromJson(Map<String, dynamic> json) {
    return FilterCatalogEntryDto(
      id: _parseInt(json['id']),
      name: (json['name'] ?? '').toString(),
      url: (json['url'] ?? '').toString(),
      rulesCount: _parseInt(json['rules_count'] ?? json['rulesCount']),
      enabled: _parseBool(json['enabled'], true),
    );
  }

  final int id;
  final String name;
  final String url;
  final int rulesCount;
  final bool enabled;
}

class CustomFilterUrlDto {
  const CustomFilterUrlDto({
    required this.url,
    required this.enabled,
    required this.rulesCount,
  });

  factory CustomFilterUrlDto.fromJson(Map<String, dynamic> json) {
    return CustomFilterUrlDto(
      url: (json['url'] ?? '').toString(),
      enabled: _parseBool(json['enabled'], true),
      rulesCount: _parseInt(json['rules_count'] ?? json['rulesCount']),
    );
  }

  final String url;
  final bool enabled;
  final int rulesCount;
}

class CustomDomainRuleDto {
  const CustomDomainRuleDto({
    required this.domain,
    required this.enabled,
  });

  factory CustomDomainRuleDto.fromJson(Map<String, dynamic> json) {
    return CustomDomainRuleDto(
      domain: (json['domain'] ?? '').toString(),
      enabled: _parseBool(json['enabled'], true),
    );
  }

  final String domain;
  final bool enabled;
}

class RecentDnsQueryDto {
  const RecentDnsQueryDto({
    required this.timestampMs,
    required this.timestampHms,
    required this.qtype,
    required this.domain,
    required this.latencyMs,
    required this.blocked,
    required this.ruleTag,
    required this.resolvedIp,
  });

  factory RecentDnsQueryDto.fromJson(Map<String, dynamic> json) {
    return RecentDnsQueryDto(
      timestampMs: _parseInt(json['timestamp_ms'] ?? json['timestampMs']),
      timestampHms: (json['timestamp_hms'] ?? json['timestampHms'] ?? '00:00:00').toString(),
      qtype: (json['qtype'] ?? 'A').toString(),
      domain: (json['domain'] ?? '').toString(),
      latencyMs: _parseInt(json['latency_ms'] ?? json['latencyMs'], 1),
      blocked: _parseBool(json['blocked']),
      ruleTag: (json['rule_tag'] ?? json['ruleTag'] ?? 'Allowed').toString(),
      resolvedIp: (json['resolved_ip'] ?? json['resolvedIp'] ?? '0.0.0.0').toString(),
    );
  }

  final int timestampMs;
  final String timestampHms;
  final String qtype;
  final String domain;
  final int latencyMs;
  final bool blocked;
  final String ruleTag;
  final String resolvedIp;
}

class DashboardStateDto {
  const DashboardStateDto({
    this.appVersion = '0.2.2',
    this.deviceName = 'AdSinkDNS',
    required this.shieldActive,
    required this.status,
    required this.dnsListenAddr,
    required this.totalQueries,
    required this.blockedQueries,
    required this.blockRatePct,
    required this.activeRulesCount,
    required this.activeListsCount,
    required this.uptimeSecs,
    required this.avgLatencyMs,
    required this.lanSyncEnabled,
    this.autoSyncEnabled = false,
    this.openInBackground = false,
    this.launchAtStartup = false,
    this.desiredShieldActive = false,
    this.androidNotificationsEnabled = true,
    this.deviceRole = 'admin',
    this.deviceId = '',
    this.userLinkMode = 'standalone',
    this.isAdminLocked = false,
    this.hasAdminVault = false,
    this.onboardingCompleted = false,
    this.lastSyncAtUnix,
    this.lastSyncPeerId,
    this.lastSyncPeerName,
    this.configHash = '',
    this.needsSync = false,
    required this.safesearchEnabled,
    this.extendedSafesearchEnabled = false,
    required this.killSwitchArmed,
    required this.screenOffCutoff,
    required this.theme,
    required this.filterCatalog,
    required this.customFilterUrls,
    required this.customDomains,
    this.allowlist = const <String>[],
    required this.recentLogs,
  });

  factory DashboardStateDto.fromJson(Map<String, dynamic> json) {
    final catalogRaw = json['filter_catalog'] ?? json['filterCatalog'];
    final customUrlsRaw = json['custom_filter_urls'] ?? json['customFilterUrls'];
    final customDomainsRaw = json['custom_domains'] ?? json['customDomains'];
    final allowlistRaw = json['allowlist'] ?? json['allowlistDomains'];
    final recentLogsRaw = json['recent_logs'] ?? json['recentLogs'];

    return DashboardStateDto(
      appVersion: (json['app_version'] ?? json['appVersion'] ?? '0.2.2').toString(),
      deviceName: (json['device_name'] ?? json['deviceName'] ?? 'AdSinkDNS').toString(),
      shieldActive: _parseBool(json['shield_active'] ?? json['shieldActive']),
      status: ProtectionStatus.fromJson(json['status']),
      dnsListenAddr: (json['dns_listen_addr'] ?? json['dnsListenAddr'] ?? '127.0.0.1:15353').toString(),
      totalQueries: _parseInt(json['total_queries'] ?? json['totalQueries']),
      blockedQueries: _parseInt(json['blocked_queries'] ?? json['blockedQueries']),
      blockRatePct: _parseDouble(json['block_rate_pct'] ?? json['blockRatePct']),
      activeRulesCount: _parseInt(json['active_rules_count'] ?? json['activeRulesCount']),
      activeListsCount: _parseInt(json['active_lists_count'] ?? json['activeListsCount']),
      uptimeSecs: _parseInt(json['uptime_secs'] ?? json['uptimeSecs']),
      avgLatencyMs: _parseDouble(json['avg_latency_ms'] ?? json['avgLatencyMs'], 1.1),
      lanSyncEnabled: _parseBool(json['lan_sync_enabled'] ?? json['lanSyncEnabled'], false),
      autoSyncEnabled: _parseBool(json['auto_sync_enabled'] ?? json['autoSyncEnabled'], false),
      openInBackground: _parseBool(json['open_in_background'] ?? json['openInBackground'], false),
      launchAtStartup: _parseBool(json['launch_at_startup'] ?? json['launchAtStartup'], false),
      desiredShieldActive: _parseBool(
        json['desired_shield_active'] ?? json['desiredShieldActive'],
        false,
      ),
      androidNotificationsEnabled: _parseBool(
        json['android_notifications_enabled'] ?? json['androidNotificationsEnabled'],
        true,
      ),
      deviceRole: (json['device_role'] ?? json['deviceRole'] ?? 'admin').toString(),
      deviceId: (json['device_id'] ?? json['deviceId'] ?? '').toString(),
      userLinkMode: (json['user_link_mode'] ?? json['userLinkMode'] ?? 'standalone').toString(),
      isAdminLocked: _parseBool(
        json['is_admin_locked'] ?? json['isAdminLocked'],
        false,
      ),
      hasAdminVault: _parseBool(
        json['has_admin_vault'] ?? json['hasAdminVault'],
        false,
      ),
      onboardingCompleted: _parseBool(
        json['onboarding_completed'] ?? json['onboardingCompleted'],
        false,
      ),
      lastSyncAtUnix: (json['last_sync_at_unix'] ?? json['lastSyncAtUnix']) == null
          ? null
          : _parseInt(json['last_sync_at_unix'] ?? json['lastSyncAtUnix']),
      lastSyncPeerId: (json['last_sync_peer_id'] ?? json['lastSyncPeerId'])?.toString(),
      lastSyncPeerName: (json['last_sync_peer_name'] ?? json['lastSyncPeerName'])?.toString(),
      configHash: (json['config_hash'] ?? json['configHash'] ?? '').toString(),
      needsSync: _parseBool(json['needs_sync'] ?? json['needsSync'], false),
      safesearchEnabled: _parseBool(json['safesearch_enabled'] ?? json['safesearchEnabled'], true),
      extendedSafesearchEnabled: _parseBool(
        json['extended_safesearch_enabled'] ?? json['extendedSafesearchEnabled'],
        false,
      ),
      killSwitchArmed: _parseBool(json['kill_switch_armed'] ?? json['killSwitchArmed'], false),
      screenOffCutoff: _parseBool(json['screen_off_cutoff'] ?? json['screenOffCutoff'], true),
      theme: ThemeModePreference.fromJson(json['theme']),
      filterCatalog: catalogRaw is List
          ? catalogRaw.whereType<Map<String, dynamic>>().map(FilterCatalogEntryDto.fromJson).toList()
          : const <FilterCatalogEntryDto>[],
      customFilterUrls: customUrlsRaw is List
          ? customUrlsRaw.whereType<Map<String, dynamic>>().map(CustomFilterUrlDto.fromJson).toList()
          : const <CustomFilterUrlDto>[],
      customDomains: customDomainsRaw is List
          ? customDomainsRaw.whereType<Map<String, dynamic>>().map(CustomDomainRuleDto.fromJson).toList()
          : const <CustomDomainRuleDto>[],
      allowlist: allowlistRaw is List
          ? allowlistRaw.map((e) => e.toString()).toList()
          : const <String>[],
      recentLogs: recentLogsRaw is List
          ? recentLogsRaw.whereType<Map<String, dynamic>>().map(RecentDnsQueryDto.fromJson).toList()
          : const <RecentDnsQueryDto>[],
    );
  }

  final String appVersion;
  final String deviceName;
  final bool shieldActive;
  final ProtectionStatus status;
  final String dnsListenAddr;
  final int totalQueries;
  final int blockedQueries;
  final double blockRatePct;
  final int activeRulesCount;
  final int activeListsCount;
  final int uptimeSecs;
  final double avgLatencyMs;
  final bool lanSyncEnabled;
  final bool autoSyncEnabled;
  final bool openInBackground;
  final bool launchAtStartup;
  final bool desiredShieldActive;
  final bool androidNotificationsEnabled;
  final String deviceRole;
  final String deviceId;
  final String userLinkMode;
  final bool isAdminLocked;
  final bool hasAdminVault;
  final bool onboardingCompleted;
  final int? lastSyncAtUnix;
  final String? lastSyncPeerId;
  final String? lastSyncPeerName;
  final String configHash;
  final bool needsSync;
  final bool safesearchEnabled;
  final bool extendedSafesearchEnabled;
  final bool killSwitchArmed;
  final bool screenOffCutoff;
  final ThemeModePreference theme;
  final List<FilterCatalogEntryDto> filterCatalog;
  final List<CustomFilterUrlDto> customFilterUrls;
  final List<CustomDomainRuleDto> customDomains;
  final List<String> allowlist;
  final List<RecentDnsQueryDto> recentLogs;
}

class ConfigSyncExportDto {
  const ConfigSyncExportDto({
    required this.qrJson,
    required this.syncCode,
    required this.devName,
    required this.ts,
    required this.flags,
    required this.filterIds,
    required this.customFilterUrls,
    required this.customDomains,
    required this.lanIp,
    required this.lanPort,
    required this.qrMatrixWidth,
    required this.qrMatrixModules,
  });

  factory ConfigSyncExportDto.fromJson(Map<String, dynamic> json) {
    final idsRaw = json['filter_ids'] ?? json['filterIds'];
    final urlsRaw = json['custom_filter_urls'] ?? json['customFilterUrls'];
    final domsRaw = json['custom_domains'] ?? json['customDomains'];
    final modsRaw = json['qr_matrix_modules'] ?? json['qrMatrixModules'];

    return ConfigSyncExportDto(
      qrJson: (json['qr_json'] ?? json['qrJson'] ?? '').toString(),
      syncCode: (json['sync_code'] ?? json['syncCode'] ?? '').toString(),
      devName: (json['dev_name'] ?? json['devName'] ?? 'AdSinkDNS').toString(),
      ts: _parseInt(json['ts']),
      flags: _parseInt(json['flags']),
      filterIds: idsRaw is List ? idsRaw.map(_parseInt).toList() : const <int>[],
      customFilterUrls: urlsRaw is List ? urlsRaw.map((e) => e.toString()).toList() : const <String>[],
      customDomains: domsRaw is List ? domsRaw.map((e) => e.toString()).toList() : const <String>[],
      lanIp: json['lan_ip']?.toString(),
      lanPort: json['lan_port'] == null ? null : _parseInt(json['lan_port']),
      qrMatrixWidth: _parseInt(json['qr_matrix_width'] ?? json['qrMatrixWidth']),
      qrMatrixModules: modsRaw is List ? modsRaw.map(_parseBool).toList() : const <bool>[],
    );
  }

  final String qrJson;
  final String syncCode;
  final String devName;
  final int ts;
  final int flags;
  final List<int> filterIds;
  final List<String> customFilterUrls;
  final List<String> customDomains;
  final String? lanIp;
  final int? lanPort;
  final int qrMatrixWidth;
  final List<bool> qrMatrixModules;
}

class ConfigSyncInspectDto {
  const ConfigSyncInspectDto({
    required this.devName,
    required this.ts,
    required this.darkTheme,
    required this.killSwitch,
    required this.screenOffCutoff,
    required this.safeSearch,
    this.includeSettings = true,
    required this.filterIds,
    required this.customFilterUrls,
    required this.customDomains,
    required this.lanIp,
    required this.lanPort,
  });

  factory ConfigSyncInspectDto.fromJson(Map<String, dynamic> json) {
    final idsRaw = json['filter_ids'] ?? json['filterIds'];
    final urlsRaw = json['custom_filter_urls'] ?? json['customFilterUrls'];
    final domsRaw = json['custom_domains'] ?? json['customDomains'];

    return ConfigSyncInspectDto(
      devName: (json['dev_name'] ?? json['devName'] ?? 'Peer Device').toString(),
      ts: _parseInt(json['ts']),
      darkTheme: _parseBool(json['dark_theme'] ?? json['darkTheme'], true),
      killSwitch: _parseBool(json['kill_switch'] ?? json['killSwitch']),
      screenOffCutoff: _parseBool(json['screen_off_cutoff'] ?? json['screenOffCutoff']),
      safeSearch: _parseBool(json['safe_search'] ?? json['safeSearch'], true),
      includeSettings: _parseBool(json['include_settings'] ?? json['includeSettings'], true),
      filterIds: idsRaw is List ? idsRaw.map(_parseInt).toList() : const <int>[],
      customFilterUrls: urlsRaw is List ? urlsRaw.map((e) => e.toString()).toList() : const <String>[],
      customDomains: domsRaw is List ? domsRaw.map((e) => e.toString()).toList() : const <String>[],
      lanIp: json['lan_ip']?.toString(),
      lanPort: json['lan_port'] == null ? null : _parseInt(json['lan_port']),
    );
  }

  final String devName;
  final int ts;
  final bool darkTheme;
  final bool killSwitch;
  final bool screenOffCutoff;
  final bool safeSearch;
  final bool includeSettings;
  final List<int> filterIds;
  final List<String> customFilterUrls;
  final List<String> customDomains;
  final String? lanIp;
  final int? lanPort;
}

class DnsLookupResultDto {
  const DnsLookupResultDto({
    required this.domain,
    required this.qtype,
    required this.blocked,
    required this.ruleTag,
    required this.resolvedIp,
    required this.latencyMs,
    required this.timestampHms,
  });

  factory DnsLookupResultDto.fromJson(Map<String, dynamic> json) {
    return DnsLookupResultDto(
      domain: (json['domain'] ?? '').toString(),
      qtype: (json['qtype'] ?? 'A').toString(),
      blocked: _parseBool(json['blocked']),
      ruleTag: (json['rule_tag'] ?? json['ruleTag'] ?? 'Allowed').toString(),
      resolvedIp: (json['resolved_ip'] ?? json['resolvedIp'] ?? '0.0.0.0').toString(),
      latencyMs: _parseInt(json['latency_ms'] ?? json['latencyMs'], 1),
      timestampHms: (json['timestamp_hms'] ?? json['timestampHms'] ?? '00:00:00').toString(),
    );
  }

  final String domain;
  final String qtype;
  final bool blocked;
  final String ruleTag;
  final String resolvedIp;
  final int latencyMs;
  final String timestampHms;
}

class LanPeerDto {
  const LanPeerDto({
    required this.devId,
    required this.devName,
    this.role = 'user',
    required this.ip,
    required this.port,
    required this.lastSeenSecsAgo,
  });

  factory LanPeerDto.fromJson(Map<String, dynamic> json) {
    return LanPeerDto(
      devId: (json['dev_id'] ?? json['devId'] ?? '').toString(),
      devName: (json['dev_name'] ?? json['devName'] ?? 'Unknown').toString(),
      role: (json['role'] ?? 'user').toString(),
      ip: (json['ip'] ?? '').toString(),
      port: _parseInt(json['port'], 15354),
      lastSeenSecsAgo: _parseInt(json['last_seen_secs_ago'] ?? json['lastSeenSecsAgo'], 0),
    );
  }

  final String devId;
  final String devName;
  final String role;
  final String ip;
  final int port;
  final int lastSeenSecsAgo;
}

class LanSyncResultDto {
  const LanSyncResultDto({
    required this.success,
    required this.peerName,
    required this.peerIp,
    required this.syncedAtUnix,
    required this.configHash,
    required this.message,
  });

  factory LanSyncResultDto.fromJson(Map<String, dynamic> json) {
    return LanSyncResultDto(
      success: _parseBool(json['success'], false),
      peerName: (json['peer_name'] ?? json['peerName'] ?? '').toString(),
      peerIp: (json['peer_ip'] ?? json['peerIp'] ?? '').toString(),
      syncedAtUnix: _parseInt(json['synced_at_unix'] ?? json['syncedAtUnix'], 0),
      configHash: (json['config_hash'] ?? json['configHash'] ?? '').toString(),
      message: (json['message'] ?? '').toString(),
    );
  }

  final bool success;
  final String peerName;
  final String peerIp;
  final int syncedAtUnix;
  final String configHash;
  final String message;
}
