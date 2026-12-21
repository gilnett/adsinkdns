part of '../main.dart';

class HexagonalShieldPainter extends CustomPainter {
  const HexagonalShieldPainter({
    required this.active,
    this.compact = false,
  });

  final bool active;
  final bool compact;

  List<Offset> _hexVertices(double cx, double cy, double r) {
    return <Offset>[
      Offset(cx, cy - r),
      Offset(cx + r * 0.866, cy - r * 0.5),
      Offset(cx + r * 0.866, cy + r * 0.5),
      Offset(cx, cy + r),
      Offset(cx - r * 0.866, cy + r * 0.5),
      Offset(cx - r * 0.866, cy - r * 0.5),
    ];
  }

  Path _buildHexPath(double cx, double cy, double r) {
    final pts = _hexVertices(cx, cy, r);
    final path = Path()..moveTo(pts[0].dx, pts[0].dy);
    for (int i = 1; i < pts.length; i++) {
      path.lineTo(pts[i].dx, pts[i].dy);
    }
    path.close();
    return path;
  }

  void _drawDashedHex(
    Canvas canvas,
    double cx,
    double cy,
    double r,
    Paint paint,
    double dashLen,
    double gapLen,
  ) {
    final pts = _hexVertices(cx, cy, r);
    for (int i = 0; i < pts.length; i++) {
      final p1 = pts[i];
      final p2 = pts[(i + 1) % pts.length];
      final dx = p2.dx - p1.dx;
      final dy = p2.dy - p1.dy;
      final dist = (p2 - p1).distance;
      if (dist <= 0) continue;
      final ux = dx / dist;
      final uy = dy / dist;
      double d = 0.0;
      while (d < dist) {
        final end = (d + dashLen).clamp(0.0, dist);
        canvas.drawLine(
          Offset(p1.dx + ux * d, p1.dy + uy * d),
          Offset(p1.dx + ux * end, p1.dy + uy * end),
          paint,
        );
        d += dashLen + gapLen;
      }
    }
  }

  @override
  void paint(Canvas canvas, Size size) {
    final cx = size.width / 2;
    final cy = size.height / 2;
    final scale = size.width / 200.0;

    if (!compact) {
      final outerRingPaint = Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.6
        ..strokeCap = StrokeCap.round
        ..color = active
            ? const Color(0x3D28C752)
            : const Color(0x266E7681);
      final midRingPaint = Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.6
        ..strokeCap = StrokeCap.round
        ..color = active
            ? const Color(0x5C28C752)
            : const Color(0x386E7681);

      _drawDashedHex(canvas, cx, cy, 92 * scale, outerRingPaint, 5 * scale, 5 * scale);
      _drawDashedHex(canvas, cx, cy, 80 * scale, midRingPaint, 4 * scale, 4 * scale);
    }

    final mainHex = _buildHexPath(cx, cy, compact ? 82 * scale : 68 * scale);
    final fillPaint = Paint()
      ..style = PaintingStyle.fill
      ..shader = active
          ? const RadialGradient(
              colors: <Color>[
                Color(0xFF1B4326),
                Color(0xFF112617),
                Color(0xFF0D1711),
              ],
            ).createShader(
              Rect.fromCircle(center: Offset(cx, cy), radius: 75 * scale),
            )
          : null
      ..color = active ? const Color(0xFF14331D) : const Color(0xFF16191E);

    final strokePaint = Paint()
      ..style = PaintingStyle.stroke
      ..strokeJoin = StrokeJoin.round
      ..strokeWidth = compact ? 2.5 : 3.2
      ..color = active ? const Color(0xFF28C752) : const Color(0xFF484F58);

    canvas.drawPath(mainHex, fillPaint);
    canvas.drawPath(mainHex, strokePaint);

    // Draw pure-vector Power Icon inside the Hexagon (immune to missing font glyphs)
    final powerColor = active
        ? const Color(0xFF28C752)
        : const Color(0xFF6E7681);
    final powerPaint = Paint()
        ..style = PaintingStyle.stroke
        ..strokeCap = StrokeCap.round
        ..strokeWidth = compact ? 2.0 : 3.4 * scale
        ..color = powerColor;

    final arcRadius = (compact ? 32.0 : 19.5) * scale;
    final arcCenter = Offset(cx, cy + (compact ? 2.0 : 1.5) * scale);
    // 300-degree power arc starting from top-right (approx -60 deg) around bottom to top-left
    const startAngle = -1.04719755; // -60 degrees in radians
    const sweepAngle = 5.23598775; // 300 degrees in radians
    canvas.drawArc(
      Rect.fromCircle(center: arcCenter, radius: arcRadius),
      startAngle,
      sweepAngle,
      false,
      powerPaint,
    );
    // Vertical top stem of the power symbol
    canvas.drawLine(
      Offset(cx, arcCenter.dy - arcRadius - (compact ? 4.0 : 3.5) * scale),
      Offset(cx, arcCenter.dy - (compact ? 2.0 : 1.5) * scale),
      powerPaint,
    );
  }

  @override
  bool shouldRepaint(covariant HexagonalShieldPainter oldDelegate) {
    return oldDelegate.active != active || oldDelegate.compact != compact;
  }
}

class QrMatrixPainter extends CustomPainter {
  const QrMatrixPainter({
    required this.matrixWidth,
    required this.modules,
  });

  final int matrixWidth;
  final List<bool> modules;

  @override
  void paint(Canvas canvas, Size size) {
    final blackPaint = Paint()
      ..color = Colors.black
      ..isAntiAlias = false;
    final greenPaint = Paint()..color = const Color(0xFF15803D);

    if (matrixWidth > 0 && modules.length == matrixWidth * matrixWidth) {
      final cell = size.width / matrixWidth;
      for (int y = 0; y < matrixWidth; y++) {
        for (int x = 0; x < matrixWidth; x++) {
          if (modules[y * matrixWidth + x]) {
            canvas.drawRect(
              Rect.fromLTWH(x * cell, y * cell, cell + 0.5, cell + 0.5),
              blackPaint,
            );
          }
        }
      }
      return;
    }

    // Fallback 5x5 deterministic grid matching maquette_mobile_pc_v3.html
    const pattern = <List<int>>[
      <int>[1, 1, 0, 1, 1],
      <int>[1, 0, 1, 0, 1],
      <int>[0, 1, 2, 1, 0],
      <int>[1, 0, 1, 0, 1],
      <int>[1, 1, 0, 1, 1],
    ];
    final cell = size.width / 5.0;
    for (int y = 0; y < 5; y++) {
      for (int x = 0; x < 5; x++) {
        final v = pattern[y][x];
        if (v == 0) continue;
        canvas.drawRect(
          Rect.fromLTWH(
            x * cell + 1.5,
            y * cell + 1.5,
            cell - 3,
            cell - 3,
          ),
          v == 2 ? greenPaint : blackPaint,
        );
      }
    }
  }

  @override
  bool shouldRepaint(covariant QrMatrixPainter oldDelegate) {
    return oldDelegate.matrixWidth != matrixWidth ||
        oldDelegate.modules.length != modules.length ||
        !identical(oldDelegate.modules, modules);
  }
}

class _BuyMeACoffeeLogoPainter extends CustomPainter {
  const _BuyMeACoffeeLogoPainter();

  @override
  void paint(Canvas canvas, Size size) {
    final w = size.width;
    final h = size.height;
    final stroke = Paint()
      ..color = const Color(0xFF111827)
      ..style = PaintingStyle.stroke
      ..strokeWidth = w * 0.10
      ..strokeCap = StrokeCap.round
      ..strokeJoin = StrokeJoin.round;

    final cupPath = Path()
      ..moveTo(w * 0.22, h * 0.34)
      ..lineTo(w * 0.72, h * 0.34)
      ..lineTo(w * 0.65, h * 0.84)
      ..quadraticBezierTo(w * 0.63, h * 0.90, w * 0.56, h * 0.90)
      ..lineTo(w * 0.38, h * 0.90)
      ..quadraticBezierTo(w * 0.31, h * 0.90, w * 0.29, h * 0.84)
      ..close();

    final fill = Paint()
      ..color = const Color(0xFFFFDD00)
      ..style = PaintingStyle.fill;
    canvas.drawPath(cupPath, fill);
    canvas.drawPath(cupPath, stroke);

    // Handle
    final handle = Path()
      ..moveTo(w * 0.71, h * 0.43)
      ..quadraticBezierTo(w * 0.88, h * 0.43, w * 0.88, h * 0.56)
      ..quadraticBezierTo(w * 0.88, h * 0.68, w * 0.69, h * 0.68);
    canvas.drawPath(handle, stroke);

    // Lid / steam
    canvas.drawLine(
      Offset(w * 0.20, h * 0.28),
      Offset(w * 0.74, h * 0.28),
      stroke,
    );
    canvas.drawLine(
      Offset(w * 0.38, h * 0.14),
      Offset(w * 0.41, h * 0.21),
      stroke,
    );
    canvas.drawLine(
      Offset(w * 0.54, h * 0.12),
      Offset(w * 0.57, h * 0.21),
      stroke,
    );
  }

  @override
  bool shouldRepaint(covariant _BuyMeACoffeeLogoPainter oldDelegate) => false;
}

class _GitHubLogoPainter extends CustomPainter {
  const _GitHubLogoPainter({this.color = const Color(0xFFE5E7EB)});

  final Color color;

  @override
  void paint(Canvas canvas, Size size) {
    final w = size.width;
    final h = size.height;
    final paint = Paint()
      ..color = color
      ..style = PaintingStyle.fill;

    // Octocat-style silhouette (head + ears + shoulders)
    final path = Path()
      ..moveTo(w * 0.50, h * 0.08)
      ..cubicTo(w * 0.25, h * 0.08, w * 0.08, h * 0.26, w * 0.08, h * 0.50)
      ..cubicTo(w * 0.08, h * 0.69, w * 0.20, h * 0.85, w * 0.37, h * 0.90)
      ..cubicTo(w * 0.39, h * 0.91, w * 0.40, h * 0.89, w * 0.40, h * 0.87)
      ..lineTo(w * 0.40, h * 0.79)
      ..cubicTo(w * 0.28, h * 0.81, w * 0.25, h * 0.74, w * 0.25, h * 0.74)
      ..cubicTo(w * 0.23, h * 0.69, w * 0.20, h * 0.68, w * 0.20, h * 0.68)
      ..cubicTo(w * 0.16, h * 0.65, w * 0.21, h * 0.65, w * 0.21, h * 0.65)
      ..cubicTo(w * 0.25, h * 0.65, w * 0.27, h * 0.70, w * 0.27, h * 0.70)
      ..cubicTo(w * 0.31, h * 0.76, w * 0.37, h * 0.74, w * 0.40, h * 0.73)
      ..cubicTo(w * 0.40, h * 0.70, w * 0.42, h * 0.68, w * 0.43, h * 0.67)
      ..cubicTo(w * 0.33, h * 0.66, w * 0.24, h * 0.62, w * 0.24, h * 0.47)
      ..cubicTo(w * 0.24, h * 0.42, w * 0.26, h * 0.39, w * 0.28, h * 0.36)
      ..cubicTo(w * 0.27, h * 0.35, w * 0.26, h * 0.30, w * 0.28, h * 0.25)
      ..cubicTo(w * 0.28, h * 0.25, w * 0.32, h * 0.24, w * 0.40, h * 0.29)
      ..cubicTo(w * 0.43, h * 0.28, w * 0.47, h * 0.28, w * 0.50, h * 0.28)
      ..cubicTo(w * 0.53, h * 0.28, w * 0.57, h * 0.28, w * 0.60, h * 0.29)
      ..cubicTo(w * 0.68, h * 0.24, w * 0.72, h * 0.25, w * 0.72, h * 0.25)
      ..cubicTo(w * 0.74, h * 0.30, w * 0.73, h * 0.35, w * 0.72, h * 0.36)
      ..cubicTo(w * 0.74, h * 0.39, w * 0.76, h * 0.42, w * 0.76, h * 0.47)
      ..cubicTo(w * 0.76, h * 0.62, w * 0.67, h * 0.66, w * 0.57, h * 0.67)
      ..cubicTo(w * 0.59, h * 0.69, w * 0.60, h * 0.72, w * 0.60, h * 0.76)
      ..lineTo(w * 0.60, h * 0.87)
      ..cubicTo(w * 0.60, h * 0.89, w * 0.61, h * 0.91, w * 0.63, h * 0.90)
      ..cubicTo(w * 0.80, h * 0.85, w * 0.92, h * 0.69, w * 0.92, h * 0.50)
      ..cubicTo(w * 0.92, h * 0.26, w * 0.75, h * 0.08, w * 0.50, h * 0.08)
      ..close();

    canvas.drawPath(path, paint);
  }

  @override
  bool shouldRepaint(covariant _GitHubLogoPainter oldDelegate) =>
      oldDelegate.color != color;
}
