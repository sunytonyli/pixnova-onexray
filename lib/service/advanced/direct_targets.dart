import 'dart:io';

/// Manual direct rules use addresses or DNS suffixes, without Xray rule syntax.
abstract final class DirectTargets {
  static final _label = RegExp(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$');
  static final _prefix = RegExp(r'^[0-9]{1,3}$');

  static List<String> normalize(Iterable<String> values) => {
    for (final value in values)
      if (value.trim().isNotEmpty) _normalizeTarget(value.trim()),
  }.toList();

  // Canonical addresses cannot contain brackets, scope IDs or URL syntax.
  static bool isIp(String target) =>
      InternetAddress.tryParse(target.split('/').first) != null;

  static String _normalizeTarget(String value) {
    if (RegExp(r'[%\[\]\s]').hasMatch(value)) {
      throw const FormatException('Invalid direct destination');
    }
    final parts = value.split('/');
    if (parts.length <= 2) {
      final address = InternetAddress.tryParse(parts.first);
      if (address != null) {
        final canonical = InternetAddress.fromRawAddress(address.rawAddress)
            .address;
        if (parts.length == 1) return canonical;
        final prefix = _prefix.hasMatch(parts.last)
            ? int.tryParse(parts.last)
            : null;
        if (prefix != null && prefix <= address.rawAddress.length * 8) {
          final bytes = address.rawAddress;
          for (var index = 0; index < bytes.length; index++) {
            final bits = (prefix - index * 8).clamp(0, 8);
            bytes[index] &= (0xff << (8 - bits)) & 0xff;
          }
          return '${InternetAddress.fromRawAddress(bytes).address}/$prefix';
        }
      }
    }

    var domain = value.toLowerCase();
    if (domain.startsWith('*.')) domain = domain.substring(2);
    if (domain.endsWith('.')) domain = domain.substring(0, domain.length - 1);
    if (domain.length <= 253 &&
        RegExp(r'[a-z]').hasMatch(domain) &&
        domain.split('.').every(_label.hasMatch)) {
      return domain;
    }
    throw const FormatException('Invalid direct destination');
  }
}
