import 'dart:io';
import 'dart:ui' show Size;

import 'package:flutter/foundation.dart'
    show FlutterError, FlutterErrorDetails;
// Test harness package (`publish_to: none`) keeps `flutter_test` in `dev_dependencies`.
// ignore: depend_on_referenced_packages
import 'package:flutter_test/flutter_test.dart';
import 'package:privsuite_app/main.dart';

const Size mobileSmall = Size(320, 568);
const Size mobileStandard = Size(390, 844);
const Size mobileBoundary = Size(719, 800);
const Size desktopBoundary = Size(720, 900);
const Size desktopStandard = Size(1280, 900);
const Size desktopWide = Size(1920, 1080);

/// Configures the test window viewport size and registers cleanup teardown.
void setTestViewport(WidgetTester tester, Size viewport) {
  tester.view.physicalSize = viewport;
  tester.view.devicePixelRatio = 1.0;
  addTearDown(tester.view.reset);
}

/// Pumps `PrivSuiteApp` at [viewport] using bounded frame pumping
/// (never `pumpAndSettle()`, because the UI runs infinite ring animations).
Future<void> pumpPrivSuiteApp(
  WidgetTester tester, {
  Size viewport = mobileStandard,
  Duration initialPump = const Duration(milliseconds: 200),
}) async {
  setTestViewport(tester, viewport);
  await tester.pumpWidget(const PrivSuiteApp());
  await tester.pump(initialPump);
}

/// Advances frames in bounded increments without waiting for infinite
/// animations to settle.
Future<void> pumpFrames(
  WidgetTester tester, {
  Duration duration = const Duration(milliseconds: 300),
  Duration step = const Duration(milliseconds: 50),
}) async {
  if (duration <= Duration.zero) {
    await tester.pump();
    return;
  }

  final stepMs = step.inMilliseconds <= 0 ? 50 : step.inMilliseconds;
  int remainingMs = duration.inMilliseconds;
  while (remainingMs > 0) {
    final chunkMs = remainingMs < stepMs ? remainingMs : stepMs;
    await tester.pump(Duration(milliseconds: chunkMs));
    remainingMs -= chunkMs;
  }
}

/// Captures `FlutterErrorDetails` emitted during [action] and restores the
/// previous `FlutterError.onError` handler cleanly.
Future<List<FlutterErrorDetails>> captureUiErrors(
  Future<void> Function() action,
) async {
  final captured = <FlutterErrorDetails>[];
  final previousOnError = FlutterError.onError;
  FlutterError.onError = captured.add;
  try {
    await action();
  } finally {
    FlutterError.onError = previousOnError;
  }
  return captured;
}

/// Fails the active test if [captured] or `tester.takeException()` contains
/// any layout overflow or Flutter framework error.
void expectNoOverflowOrFrameworkErrors(
  WidgetTester tester, [
  List<FlutterErrorDetails> captured = const <FlutterErrorDetails>[],
]) {
  final messages = <String>[];
  for (final details in captured) {
    messages.add(details.exceptionAsString());
  }

  Object? pendingException;
  while ((pendingException = tester.takeException()) != null) {
    messages.add(pendingException.toString());
  }

  if (messages.isEmpty) {
    return;
  }

  final hasOverflow = messages.any(
    (msg) => msg.contains('overflowed') || msg.contains('RenderFlex'),
  );
  final category = hasOverflow ? 'layout overflow / framework' : 'framework';
  fail(
    'Unexpected $category errors (${messages.length}):\n'
    '${messages.join('\n---\n')}',
  );
}

/// Walks upward from [Directory.current] to locate the PrivSuite repository
/// root containing `app/lib/main.dart` and `tests_e2e_v02/flutter_e2e/pubspec.yaml`.
Directory resolveRepoRoot() {
  Directory current = Directory.current.absolute;
  while (true) {
    final sep = Platform.pathSeparator;
    final mainDart = File('${current.path}${sep}app${sep}lib${sep}main.dart');
    final e2ePubspec = File(
      '${current.path}${sep}tests_e2e_v02${sep}flutter_e2e${sep}pubspec.yaml',
    );
    if (mainDart.existsSync() && e2ePubspec.existsSync()) {
      return current;
    }
    final parent = current.parent;
    if (parent.path == current.path) {
      break;
    }
    current = parent;
  }
  throw StateError(
    'Unable to locate PrivSuite repository root from ${Directory.current.path}.',
  );
}

/// Scans all `.dart` files recursively under [rootDir] for disallowed emoji
/// characters and returns formatted violation descriptions.
List<String> findEmojiViolationsInDartTree(Directory rootDir) {
  if (!rootDir.existsSync()) {
    throw StateError('Dart source directory does not exist: ${rootDir.path}');
  }

  final emojiRegex = RegExp(
    r'[\u{1F300}-\u{1F64F}\u{1F680}-\u{1F6FF}\u{2600}-\u{26FF}\u{2700}-\u{27BF}\u{1F900}-\u{1F9FF}\u{1F1E0}-\u{1F1FF}]',
    unicode: true,
  );
  final violations = <String>[];
  final dartFiles = rootDir
      .listSync(recursive: true)
      .whereType<File>()
      .where((f) => f.path.endsWith('.dart'))
      .toList()
    ..sort((a, b) => a.path.compareTo(b.path));

  for (final file in dartFiles) {
    final content = file.readAsStringSync();
    final matches = emojiRegex.allMatches(content).toList();
    if (matches.isNotEmpty) {
      final tokens = matches.map((m) => m.group(0)).join(', ');
      violations.add('${file.path}: $tokens');
    }
  }
  return violations;
}
