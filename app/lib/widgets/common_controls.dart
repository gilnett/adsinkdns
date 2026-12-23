part of '../main.dart';

extension _CommonControlsUI on _AdSinkDnsAppState {
  Widget _buildStatusNotificationBanner() {
    final msg = _statusBannerMessage;
    if (msg == null) return const SizedBox.shrink();
    final color = _statusBannerIsError ? _redBlock : _greenMain;
    return Container(
      key: const Key('status_notification_banner'),
      margin: const EdgeInsets.symmetric(horizontal: 16, vertical: 4),
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.14),
        borderRadius: BorderRadius.circular(8),
        border: Border.all(color: color.withValues(alpha: 0.45)),
      ),
      child: Row(
        children: <Widget>[
          Icon(
            _statusBannerIsError
                ? Icons.block_rounded
                : Icons.shield_outlined,
            size: 16,
            color: color,
          ),
          const SizedBox(width: 8),
          Expanded(
            child: Text(
              msg,
              style: TextStyle(
                fontSize: 12,
                fontWeight: FontWeight.w600,
                color: _textMain,
              ),
            ),
          ),
          _buildClickable(
            onTap: () => _updateState(() => _statusBannerMessage = null),
            child: Icon(Icons.close_rounded, size: 15, color: _textSub),
          ),
        ],
      ),
    );
  }

  Widget _buildRefBadge(String text) {
    return Container(
      margin: const EdgeInsets.only(right: 6),
      padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 2),
      decoration: BoxDecoration(
        color: _greenMain.withValues(alpha: 0.14),
        borderRadius: BorderRadius.circular(5),
        border: Border.all(color: _greenMain.withValues(alpha: 0.35)),
      ),
      child: Text(
        text,
        style: const TextStyle(
          fontSize: 10.5,
          fontFamily: 'Consolas',
          fontWeight: FontWeight.w700,
          color: _greenMain,
        ),
      ),
    );
  }

  Widget _buildPillToggle({
    required Key key,
    required bool value,
    required ValueChanged<bool> onChanged,
  }) {
    return _buildClickable(
      key: key,
      onTap: () => onChanged(!value),
      child: AnimatedContainer(
        duration: const Duration(milliseconds: 160),
        width: 42,
        height: 24,
        padding: const EdgeInsets.all(2),
        decoration: BoxDecoration(
          color: value
              ? _greenMain.withValues(alpha: 0.25)
              : const Color(0xFF2B3038),
          borderRadius: BorderRadius.circular(999),
          border: Border.all(
            color: value ? _greenMain : const Color(0x22FFFFFF),
          ),
        ),
        alignment: value ? Alignment.centerRight : Alignment.centerLeft,
        child: Container(
          width: 18,
          height: 18,
          decoration: BoxDecoration(
            shape: BoxShape.circle,
            color: value ? _greenMain : const Color(0xFF9CA3AF),
          ),
        ),
      ),
    );
  }

  Widget _buildMonoTextField({
    required Key key,
    required TextEditingController controller,
    required String hintText,
    bool readOnly = false,
  }) {
    return SizedBox(
      height: 36,
      child: TextField(
        key: key,
        controller: controller,
        readOnly: readOnly,
        style: TextStyle(
          fontSize: 12,
          fontFamily: 'Consolas',
          color: _textMain,
        ),
        decoration: InputDecoration(
          hintText: hintText,
          hintStyle: TextStyle(fontSize: 11.5, color: _textSub),
          filled: true,
          fillColor: _bgInput,
          contentPadding:
              const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
          enabledBorder: OutlineInputBorder(
            borderRadius: BorderRadius.circular(6),
            borderSide: BorderSide(color: _borderSubtle),
          ),
          focusedBorder: OutlineInputBorder(
            borderRadius: BorderRadius.circular(6),
            borderSide: const BorderSide(color: _greenMain),
          ),
        ),
      ),
    );
  }

  Widget _buildClickable({
    Key? key,
    HitTestBehavior? behavior,
    required VoidCallback? onTap,
    required Widget child,
  }) {
    return MouseRegion(
      cursor: onTap != null
          ? SystemMouseCursors.click
          : SystemMouseCursors.basic,
      child: GestureDetector(
        key: key,
        behavior: behavior ?? HitTestBehavior.opaque,
        onTap: onTap,
        child: child,
      ),
    );
  }

  Widget _buildActionButton({
    required Key key,
    required String label,
    required bool primary,
    bool danger = false,
    required VoidCallback? onTap,
  }) {
    final bgColor = danger
        ? (_isDark ? const Color(0xFF2B1619) : const Color(0xFFFEE2E2))
        : primary
            ? _greenMain
            : (_isDark ? const Color(0xFF1E242B) : const Color(0xFFE5E7EB));
    final borderColor = danger
        ? _redBlock.withValues(alpha: 0.28)
        : primary
            ? _greenMain
            : (_isDark ? const Color(0xFF2E3640) : const Color(0xFFCBD5E1));
    final textColor = danger
        ? (_isDark ? const Color(0xFFF87171) : const Color(0xFFDC2626))
        : primary
            ? const Color(0xFF0A0F0D)
            : _textMain;

    return _buildClickable(
      key: key,
      behavior: HitTestBehavior.opaque,
      onTap: onTap,
      child: Container(
        padding: const EdgeInsets.symmetric(horizontal: 13, vertical: 8),
        decoration: BoxDecoration(
          color: bgColor,
          borderRadius: BorderRadius.circular(7),
          border: Border.all(color: borderColor, width: 1),
        ),
        child: Text(
          label,
          textAlign: TextAlign.center,
          style: TextStyle(
            fontSize: 12,
            fontWeight: FontWeight.w600,
            color: textColor,
          ),
        ),
      ),
    );
  }
}
