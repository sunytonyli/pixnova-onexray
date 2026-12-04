import 'dart:io';

import 'package:onexray/service/advanced/direct_targets.dart';

/// The macOS resolver view is captured before the relay installs its scope.
typedef MacDirectDns = ({
  List<String> domains,
  List<({String domain, List<({String address, int port})> servers})> groups,
});

bool _matches(String name, String suffix) =>
    name == suffix || name.endsWith('.$suffix');

Future<MacDirectDns?> macDirectDns(List<String> targets) async {
  final domains = targets
      .where((value) => !DirectTargets.isIp(value) && !_matches(value, 'local'))
      .toList();
  if (domains.isEmpty) return null;
  final result = await Process.run('/usr/sbin/scutil', ['--dns']);
  if (result.exitCode != 0) {
    throw const FormatException('Could not read the macOS DNS configuration');
  }
  return parseMacDirectDns(domains, result.stdout as String);
}

MacDirectDns parseMacDirectDns(List<String> domains, String output) {
  // The scoped section describes per-interface copies of the unscoped resolver
  // set. Selection by name uses the supplemental resolvers above that section.
  final view = output.split('DNS configuration (for scoped queries)').first;
  final blocks = view.split(RegExp(r'^resolver #\d+\s*$', multiLine: true));
  final resolvers =
      <
        ({String domain, List<({String address, int port})> servers, int order})
      >[];
  String? field(String block, String name) => RegExp(
    '^\\s*$name\\s*:\\s*(.+)\$',
    multiLine: true,
  ).firstMatch(block)?.group(1)?.trim();

  for (final block in blocks.skip(1)) {
    final resolverOptions = field(block, 'options') ?? '';
    if (resolverOptions.contains('mdns') ||
        resolverOptions.contains('pixnova-direct')) {
      continue;
    }
    final domain = field(block, 'domain')?.toLowerCase() ?? '';
    final port = int.tryParse(field(block, 'port') ?? '') ?? 53;
    if (port < 1 || port > 65535) continue;
    final servers = [
      for (final match in RegExp(
        r'^\s*nameserver\[\d+\]\s*:\s*(\S+)',
        multiLine: true,
      ).allMatches(block))
        if (InternetAddress.tryParse(match[1]!.split('%').first)
            case final address?)
          (address: address.address, port: port),
    ];
    if (servers.isNotEmpty) {
      resolvers.add((
        domain: domain,
        servers: servers,
        order: int.tryParse(field(block, 'order') ?? '') ?? 0,
      ));
    }
  }
  resolvers.sort((a, b) {
    final specificity = b.domain.length.compareTo(a.domain.length);
    return specificity == 0 ? a.order.compareTo(b.order) : specificity;
  });
  final scopes = {
    ...domains,
    for (final resolver in resolvers)
      if (domains.any((domain) => _matches(resolver.domain, domain)))
        resolver.domain,
  }.toList()..sort((a, b) => b.length.compareTo(a.length));
  final groups =
      <({String domain, List<({String address, int port})> servers})>[];
  for (final scope in scopes) {
    final match = resolvers
        .where((entry) => entry.domain.isEmpty || _matches(scope, entry.domain))
        .firstOrNull;
    if (match == null) {
      throw FormatException('No macOS DNS resolver is available for $scope');
    }
    groups.add((domain: scope, servers: match.servers.toSet().toList()));
  }
  return (domains: scopes, groups: groups);
}
