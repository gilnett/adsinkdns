import 'package:adsinkdns_app/src/rust/api/dto.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('Android MethodChannel contract mocks', () {
    const vpnChannel = MethodChannel('com.adsinkdns.app/vpn');

    tearDown(() {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(vpnChannel, null);
    });

    test('startVpn and stopVpn propagate structured channel responses', () async {
      final calls = <String>[];
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(vpnChannel, (MethodCall call) async {
        calls.add(call.method);
        if (call.method == 'startVpn') {
          return true;
        }
        if (call.method == 'stopVpn') {
          return true;
        }
        throw PlatformException(
          code: 'UNSUPPORTED',
          message: 'Unexpected method ${call.method}',
        );
      });

      final started = await vpnChannel.invokeMethod<bool>('startVpn');
      final stopped = await vpnChannel.invokeMethod<bool>('stopVpn');

      expect(started, isTrue);
      expect(stopped, isTrue);
      expect(calls, equals(<String>['startVpn', 'stopVpn']));
    });

    test('startVpn surfaces PlatformException when VPN permission is denied', () async {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(vpnChannel, (MethodCall call) async {
        throw PlatformException(
          code: 'VPN_PERMISSION_DENIED',
          message: 'User cancelled VPN consent',
        );
      });

      await expectLater(
        () => vpnChannel.invokeMethod<bool>('startVpn'),
        throwsA(
          isA<PlatformException>().having(
            (e) => e.code,
            'code',
            'VPN_PERMISSION_DENIED',
          ),
        ),
      );
    });
  });

  group('DashboardStateDto serialization coverage', () {
    test('fromJson preserves extendedSafeSearchEnabled and allowlist', () {
      final dto = DashboardStateDto.fromJson(<String, dynamic>{
        'device_name': 'UnitTest-Node',
        'lan_sync_enabled': true,
        'safe_search_enabled': true,
        'extended_safesearch_enabled': true,
        'allowlist': <String>['trusted.example', 'printer.local'],
        'onboarding_completed': true,
      });

      expect(dto.deviceName, equals('UnitTest-Node'));
      expect(dto.lanSyncEnabled, isTrue);
      expect(dto.safesearchEnabled, isTrue);
      expect(dto.extendedSafesearchEnabled, isTrue);
      expect(dto.allowlist, equals(<String>['trusted.example', 'printer.local']));
      expect(dto.onboardingCompleted, isTrue);
    });
  });
}
