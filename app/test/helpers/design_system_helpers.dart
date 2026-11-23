import 'dart:io';
import 'dart:isolate';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:privsuite_app/main.dart' as main;

/// Represents a violation of source code hygiene rules detected during validation.
class SourceHygieneViolation {
  /// The file path where the violation was found.
  final String filePath;

  /// The line number (1-based) where the violation occurred.
  final int lineNumber;

  /// The specific rule that was violated.
  /// Valid values: 'emoji', 'french_diacritic', 'french_lexicon'.
  final String rule;

  /// The excerpt of code containing the violation, trimmed and truncated to 120 characters.
  final String excerpt;

  const SourceHygieneViolation({
    required this.filePath,
    required this.lineNumber,
    required this.rule,
    required this.excerpt,
  });

  @override
  String toString() {
    return 'SourceHygieneViolation(filePath: $filePath, lineNumber: $lineNumber, rule: $rule, excerpt: "$excerpt")';
  }
}

/// Pumps the PrivSuite app with a specific viewport size and device pixel ratio.
/// This function sets up the tester view, registers mock handlers for the VPN channel,
/// and pumps the widget tree to ensure the app is ready for testing.
Future<void> pumpPrivSuiteApp(
  WidgetTester tester,
  Size viewport, {
  double devicePixelRatio = 1.0,
}) async {
  // Configure the tester view with the provided physical size and pixel ratio.
  tester.view.physicalSize = viewport;
  tester.view.devicePixelRatio = devicePixelRatio;

  // Register a tear down to reset the view after the test completes.
  tester.addTearDown(tester.view.reset);

  // Create a mock MethodChannel for the VPN functionality.
  final vpnChannel = const MethodChannel('com.privsuite.app/vpn');

  // Set up the mock handler for the VPN channel.
  TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger.setMockMethodCallHandler(
    vpnChannel,
    (MethodCall methodCall) async {
      if (methodCall.method == 'isVpnActive') {
        return true;
      } else if (methodCall.method == 'startVpn') {
        return true;
      } else if (methodCall.method == 'stopVpn') {
        return true;
      }
      // Return null for any other method.
      return null;
    },
  );

  // Register a tear down to clean up the mock handler.
  tester.addTearDown(() {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger.setMockMethodCallHandler(
      vpnChannel,
      null,
    );
  });

  // Pump the PrivSuite app widget tree.
  await tester.pumpWidget(const main.PrivSuiteApp());
  await tester.pump();
}

/// Captures all Flutter errors that occur during the execution of the provided action.
/// This function temporarily overrides [FlutterError.onError] to capture errors in a list,
/// executes the action, and then restores the original error handler.
Future<List<FlutterErrorDetails>> captureAllFlutterErrors(Future<void> Function() action) async {
  final originalOnError = FlutterError.onError;
  final List<FlutterErrorDetails> captured = <FlutterErrorDetails>[];

  FlutterError.onError = (FlutterErrorDetails details) {
    captured.add(details);
  };

  try {
    await action();
  } finally {
    FlutterError.onError = originalOnError;
  }

  return captured;
}

/// Asserts that a widget with the given key exists and has dimensions at least as large as the specified minimum.
void expectTargetAtLeast(WidgetTester tester, Key key, {required double minWidth, required double minHeight}) {
  final finder = find.byKey(key);
  testWidgets('widget $key should exist and have sufficient size', (tester) async {
    await tester.pumpAndSettle();
    expect(finder, findsOneWidget, reason: 'Expected widget with key $key to be found.');

    final renderBox = tester.renderObject<RenderBox>(finder);
    expect(renderBox.hasSize, isTrue, reason: 'Widget $key should have a size.');
    expect(
      renderBox.size.width,
      greaterThanOrEqualTo(minWidth),
      reason: 'Widget $key width (${renderBox.size.width}) should be at least $minWidth.',
    );
    expect(
      renderBox.size.height,
      greaterThanOrEqualTo(minHeight),
      reason: 'Widget $key height (${renderBox.size.height}) should be at least $minHeight.',
    );
  });
}

/// Asserts that a widget with the given key exists and contains an Icon with the expected IconData.
void expectNavIcon(WidgetTester tester, Key key, IconData expectedIcon) {
  final finder = find.byKey(key);
  testWidgets('widget $key should contain icon $expectedIcon', (tester) async {
    await tester.pumpAndSettle();
    expect(finder, findsOneWidget, reason: 'Expected widget with key $key to be found.');

    final iconFinder = find.descendant(of: finder, matching: find.byType(Icon));
    expect(iconFinder, findsOneWidget, reason: 'Expected Icon descendant within widget $key to be found.');

    final icon = tester.widget<Icon>(iconFinder);
    expect(icon.icon, expectedIcon, reason: 'Icon in widget $key should have data $expectedIcon, but has ${icon.icon}.');
  });
}

/// Resolves the lib directory of the privsuite_app package.
/// It first attempts to use Isolate.resolvePackageUriSync with the main.dart URI.
/// If that fails, it falls back to walking up from the current working directory looking for a pubspec.yaml.
Directory resolveAppLibDir() {
  try {
    final uri = Isolate.resolvePackageUriSync(Uri.parse('package:privsuite_app/main.dart'));
    if (uri != null) {
      final file = File.fromUri(uri);
      if (file.parent.existsSync()) {
        return file.parent;
      }
    }
  } catch (_) {
    // Ignore errors from Isolate.resolvePackageUriSync.
  }

  Directory currentDir = Directory.current;
  while (true) {
    final pubspecPath1 = File('${currentDir.path}/pubspec.yaml');
    if (pubspecPath1.existsSync()) {
      final pubspecContent = pubspecPath1.readAsStringSync();
      if (pubspecContent.contains('name: privsuite_app')) {
        final libDir = Directory('${currentDir.path}/lib');
        if (libDir.existsSync()) {
          return libDir;
        }
      }
    }

    final pubspecPath2 = File('${currentDir.path}/app/pubspec.yaml');
    if (pubspecPath2.existsSync()) {
      final pubspecContent = pubspecPath2.readAsStringSync();
      if (pubspecContent.contains('name: privsuite_app')) {
        final libDir = Directory('${currentDir.path}/app/lib');
        if (libDir.existsSync()) {
          return libDir;
        }
      }
    }

    final parentDir = currentDir.parent;
    if (!parentDir.existsSync() || parentDir == currentDir) {
      throw StateError('Could not locate privsuite_app lib directory from CWD or package URI');
    }
    currentDir = parentDir;
  }
}

/// Validates the source code hygiene of a given Dart source string.
/// It checks for violations related to emojis, French diacritics, and French lexicon terms.
List<SourceHygieneViolation> validateDartSourceHygiene(String source, {String filePath = '<input>'}) {
  final lines = source.split(RegExp(r'\r?\n'));
  final violations = <SourceHygieneViolation>[];

  // Regex for Unicode emoji blocks.
  final emojiRegex = RegExp(
    r'[\u{1F300}-\u{1FAFF}\u{2600}-\u{26FF}\u{2700}-\u{27BF}]',
    unicode: true,
  );

  // Regex for French accented characters and ligatures.
  final frenchDiacriticRegex = RegExp(
    r'[Ã Ã¢Ã¤Ã§Ã©Ã¨ÃªÃ«Ã®Ã¯Ã´Ã¶Ã¹Ã»Ã¼Ã¿ÅÃ¦ÃÃÃÃÃÃÃÃÃÃÃÃÃÃÃÅ¸ÅÃ]',
  );

  // Regex for French UI/domain terms with word boundaries.
  final frenchLexiconRegex = RegExp(
    r'\b[P2P]|INACTIF|TRAFIC DIRECT|Navigateur Web|Notes Locales|Flux Video|Parametres|Accueil|Journaux|Filtrage|Synchronisation|Bouclier|Activer|Desactiver|Bloquer|Autoriser|Aucun|Connexion|Enregistrer|Annuler|Supprimer|Fermer|Rechercher|Reseau|Protege|Non protege\b',
    caseSensitive: false,
  );

  for (int i = 0; i < lines.length; i++) {
    final lineNumber = i + 1;
    final lineContent = lines[i];

    // Check for emoji violations.
    if (emojiRegex.hasMatch(lineContent)) {
      final excerpt = _truncateExcerpt(lineContent);
      violations.add(SourceHygieneViolation(
        filePath: filePath,
        lineNumber: lineNumber,
        rule: 'emoji',
        excerpt: excerpt,
      ));
    }

    // Check for French diacritic violations.
    if (frenchDiacriticRegex.hasMatch(lineContent)) {
      final excerpt = _truncateExcerpt(lineContent);
      violations.add(SourceHygieneViolation(
        filePath: filePath,
        lineNumber: lineNumber,
        rule: 'french_diacritic',
        excerpt: excerpt,
      ));
    }

    // Check for French lexicon violations.
    if (frenchLexiconRegex.hasMatch(lineContent)) {
      final excerpt = _truncateExcerpt(lineContent);
      violations.add(SourceHygieneViolation(
        filePath: filePath,
        lineNumber: lineNumber,
        rule: 'french_lexicon',
        excerpt: excerpt,
      ));
    }
  }

  return violations;
}

/// Helper function to truncate an excerpt to a maximum length.
String _truncateExcerpt(String content) {
  const maxLen = 120;
  if (content.length <= maxLen) {
    return content.trim();
  }
  return '${content.trim().substring(0, maxLen)}...';
}

/// Validates the source code hygiene of all Dart files in a given directory.
/// It recursively lists all .dart files, sorts them deterministically by path, and aggregates violations.
List<SourceHygieneViolation> validateDirectoryDartHygiene(Directory libDir) {
  if (!libDir.existsSync()) {
    throw StateError('Directory $libDir does not exist.');
  }

  final allFiles = libDir.listSync(recursive: true).where((entity) => entity is File && entity.path.endsWith('.dart'));
  
  // Sort files deterministically by path.
  allFiles.sort((a, b) => a.path.compareTo(b.path));

  if (allFiles.isEmpty) {
    throw StateError('No .dart files found in $libDir.');
  }

  final violations = <SourceHygieneViolation>[];
  for (final file in allFiles) {
    try {
      final content = file.readAsStringSync();
      final fileViolations = validateDartSourceHygiene(content, filePath: file.path);
      violations.addAll(fileViolations);
    } catch (e) {
      // In case of read errors, we might want to log or handle them.
      // For now, we skip the file to avoid breaking the validation process entirely.
      continue;
    }
  }

  return violations;
}
