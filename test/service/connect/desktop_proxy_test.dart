import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:onexray/core/ffi/windows/mode.dart';
import 'package:onexray/core/pigeon/model.dart';
import 'package:onexray/core/pigeon/messages.g.dart';
import 'package:onexray/service/advanced/platform_policy.dart';
import 'package:onexray/service/connect/compiler.dart';
import 'package:onexray/service/connect/macos_direct_dns.dart';
import 'package:onexray/service/connect/runtime.dart';
import 'package:onexray/service/connect/runtime_host.dart';
import 'package:onexray/service/connect/routing/custom/advanced.dart';
import 'package:onexray/service/connect/settings.dart';
import 'package:onexray/service/connect/routing/region_catalog.dart';

RuntimeOptions _options(
  ConnectionPlatform platform, {
  WindowsMode? mode,
  bool proxy = true,
}) => RuntimeOptions(
  platform: platform,
  windowsMode: mode,
  proxyMode: proxy,
  sessionDirectory: '/unused',
  metricsPort: 18081,
  socksPort: 10808,
  lanProxyEnabled: true,
  lanProxyPort: 11024,
);

final _node = ResolvedServer(
  id: 1,
  sourceId: 0,
  outbound: {'protocol': 'freedom'},
);

NativeVpnCommandResult _success(VpnStatus status) => NativeVpnCommandResult(
  state: NativeVpnCommandState.success,
  status: status,
);

ConnectionRuntime _runtime({bool proxy = true}) {
  final configuration = ConnectionConfiguration(
    policy: PlatformPolicy.fromJson({
      'captureMode': proxy ? 'proxy' : 'tun',
      'autoSetSystemProxy': proxy,
    }),
    connection: ConnectionSettings(trafficMode: TrafficMode.allVpn),
  );
  final compiled = ConnectionCompiler.compile(
    settings: configuration.connection,
    entries: [_node],
    regions: const RegionCatalog.empty(),
    options: _options(ConnectionPlatform.macos, proxy: proxy),
  );
  return ConnectionRuntime.create(
    configuration: configuration,
    compiled: compiled,
    platform: ConnectionPlatform.macos,
    request: StartVpnRequest(
      null,
      '10808',
      '18081',
      jsonEncode(
        LibXrayInvokeRequest(
          method: LibXrayMethod.runXray,
          payload: RunXrayRequest(compiled.xrayJson).toJson(),
        ).toJson(),
      ),
      captureMode: proxy ? 'proxy' : 'tun',
      autoSetSystemProxy: proxy,
    ),
  );
}

void main() {
  test(
    'standalone macOS TUN keeps a private SOCKS listener and binds outbounds',
    () {
      final compiled = ConnectionCompiler.compile(
        settings: ConnectionSettings(trafficMode: TrafficMode.allVpn),
        entries: [_node],
        regions: const RegionCatalog.empty(),
        options: RuntimeOptions(
          platform: ConnectionPlatform.macos,
          proxyMode: true,
          standaloneTun: true,
          interfaceName: 'en0',
          sessionDirectory: '/unused',
          metricsPort: 18081,
          socksPort: 10808,
        ),
      ).config;
      final inbounds = (compiled['inbounds'] as List).cast<Map>();
      expect(inbounds.any((value) => value['protocol'] == 'tun'), isFalse);
      final socks = inbounds.singleWhere((value) => value['tag'] == 'tunIn');
      expect(socks['protocol'], 'socks');
      expect(socks['listen'], '127.0.0.1');
      expect(socks['settings']['udp'], isTrue);
      for (final outbound in (compiled['outbounds'] as List).cast<Map>()) {
        if (outbound['protocol'] == 'freedom') {
          expect(outbound['streamSettings']['sockopt']['interface'], 'en0');
        }
      }
    },
  );

  test('manual direct targets precede the ordinary proxy rules', () {
    final compiled = ConnectionCompiler.compile(
      settings: ConnectionSettings(trafficMode: TrafficMode.allVpn),
      entries: [_node],
      regions: const RegionCatalog.empty(),
      options: RuntimeOptions(
        platform: ConnectionPlatform.macos,
        proxyMode: true,
        standaloneTun: true,
        standaloneDirectTargets: ['cbi.com', '192.168.0.8', '10.0.0.0/8'],
        interfaceName: 'en0',
        sessionDirectory: '/unused',
        metricsPort: 18081,
        socksPort: 10808,
      ),
    ).config;
    final managed = (compiled['inbounds'] as List).first as Map;
    expect(managed['sniffing']['routeOnly'], isTrue);
    final rules = (compiled['routing']['rules'] as List).cast<Map>();
    expect(rules[0]['ip'], ['192.168.0.8', '10.0.0.0/8']);
    expect(rules[1]['domain'], ['domain:cbi.com']);
    final tag = rules[0]['outboundTag'];
    expect(rules[1]['outboundTag'], tag);
    expect(
      rules.take(2).every((rule) => rule['inboundTag'].single == 'tunIn'),
      isTrue,
    );
    final direct = (compiled['outbounds'] as List).singleWhere(
      (entry) => entry['tag'] == tag,
    );
    expect(direct['protocol'], 'freedom');
    expect(direct['streamSettings']['sockopt']['interface'], 'en0');
  });

  test('macOS direct DNS keeps the most specific original resolver', () {
    final scope = parseMacDirectDns(
      ['cbi.test'],
      """
DNS configuration

resolver #1
  nameserver[0] : 192.168.1.1

resolver #2
  domain : git.cbi.test
  nameserver[0] : 10.4.0.53
  port : 1053
  order : 200
  flags : Supplemental

resolver #3
  domain : cbi.test
  nameserver[0] : 127.0.0.1
  port : 49245
  options : pixnova-direct
  order : 1
  flags : Supplemental

DNS configuration (for scoped queries)

resolver #1
  nameserver[0] : 10.13.0.53
""",
    );
    expect(scope.domains, ['git.cbi.test', 'cbi.test']);
    expect(scope.groups.first.servers.single, (
      address: '10.4.0.53',
      port: 1053,
    ));
    expect(scope.groups.last.servers.single, (
      address: '192.168.1.1',
      port: 53,
    ));
  });

  final xrayFixture = Platform.environment['ONEXRAY_DIRECT_TEST_XRAY'];
  test(
    'Xray sends listed IPs and detected domains direct ahead of Raw rules',
    () async {
      final root = await Directory.systemTemp.createTemp(
        'pixnova-direct-test-',
      );
      addTearDown(() => root.delete(recursive: true));
      final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(() => server.close(force: true));
      server.listen((request) async {
        request.response.write('direct-ok');
        await request.response.close();
      });
      final dns = await RawDatagramSocket.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(dns.close);
      var localQueries = 0;
      dns.listen((event) {
        if (event != RawSocketEvent.read) return;
        final query = dns.receive();
        if (query == null) return;
        localQueries++;
        // The test core only issues an A question. Copy its question and
        // return a loopback address for the actual local HTTP server.
        final nameEnd = query.data.indexOf(0, 12);
        dns.send(
          [
            ...query.data.take(2),
            0x81,
            0x80,
            0,
            1,
            0,
            1,
            0,
            0,
            0,
            0,
            ...query.data.sublist(12, nameEnd + 5),
            0xc0,
            0x0c,
            0,
            1,
            0,
            1,
            0,
            0,
            0,
            1,
            0,
            4,
            127,
            0,
            0,
            1,
          ],
          query.address,
          query.port,
        );
      });
      for (final (targets, matchedHost, useLocalDns) in [
        (['127.0.0.1'], '127.0.0.1', false),
        (['cbi.test'], 'internal.cbi.test', false),
        (['cbi.test'], 'internal.cbi.test', true),
      ]) {
        Future<int> freePort() async {
          final probe = await ServerSocket.bind(
            InternetAddress.loopbackIPv4,
            0,
          );
          final port = probe.port;
          await probe.close();
          return port;
        }

        final socksPort = await freePort();
        final metricsPort = await freePort();
        final config = ConnectionCompiler.compile(
          settings: ConnectionSettings(expert: true),
          entries: const [],
          raw: {
            'dns': {
              'servers': ['1.1.1.1'],
            },
            'outbounds': [
              {'tag': 'default-block', 'protocol': 'blackhole'},
            ],
            'routing': {
              'rules': [
                {
                  'inboundTag': ['tunIn'],
                  'outboundTag': 'default-block',
                },
              ],
            },
          },
          regions: const RegionCatalog.empty(),
          options: RuntimeOptions(
            platform: ConnectionPlatform.macos,
            proxyMode: true,
            standaloneTun: true,
            standaloneDirectTargets: targets,
            ipv6: !useLocalDns,
            macDirectDns: useLocalDns
                ? (
                    domains: ['cbi.test'],
                    groups: [
                      (
                        domain: 'cbi.test',
                        servers: [(address: '127.0.0.1', port: dns.port)],
                      ),
                    ],
                  )
                : null,
            interfaceName: Platform.isMacOS ? 'lo0' : 'lo',
            sessionDirectory: root.path,
            metricsPort: metricsPort,
            socksPort: socksPort,
          ),
        );
        final path = File('${root.path}/xray.json');
        await path.writeAsString(config.xrayJson);
        final core = await Process.start(xrayFixture!, [
          'run',
          '-config',
          path.path,
        ]);
        final stderr = utf8.decoder.bind(core.stderr).join();
        final stdout = utf8.decoder.bind(core.stdout).join();
        try {
          var ready = false;
          for (var attempt = 0; attempt < 40; attempt++) {
            try {
              final socket = await Socket.connect(
                InternetAddress.loopbackIPv4,
                socksPort,
                timeout: const Duration(milliseconds: 200),
              );
              socket.destroy();
              ready = true;
              break;
            } on SocketException {
              await Future<void>.delayed(const Duration(milliseconds: 50));
            }
          }
          if (!ready) {
            core.kill();
            fail('Xray did not start: ${await stderr} ${await stdout}');
          }
          Future<ProcessResult> request(String host) =>
              Process.run('/usr/bin/curl', [
                '--noproxy',
                '',
                useLocalDns ? '--socks5-hostname' : '--socks5',
                '127.0.0.1:$socksPort',
                '--header',
                'Host: $host',
                '--max-time',
                '4',
                '--fail',
                '--silent',
                '--show-error',
                'http://${useLocalDns ? host : '127.0.0.1'}:${server.port}/',
              ]);

          final direct = await request(matchedHost);
          expect(direct.exitCode, 0, reason: '${direct.stderr}');
          expect(direct.stdout, 'direct-ok');
          if (useLocalDns) expect(localQueries, greaterThan(0));
          if (matchedHost != '127.0.0.1') {
            final unmatched = await request('not-cbi.test');
            expect(unmatched.exitCode, isNot(0));
          }
        } finally {
          core.kill();
          await core.exitCode.timeout(const Duration(seconds: 5));
        }
      }
    },
    skip: xrayFixture == null
        ? 'Requires the pinned Xray fixture binary'
        : false,
  );

  for (final platform in [
    ConnectionPlatform.macos,
    ConnectionPlatform.windows,
    ConnectionPlatform.linux,
  ]) {
    test(
      'proxy $platform compiles a private mixed listener without a network interface',
      () {
        final compiled = ConnectionCompiler.compile(
          settings: ConnectionSettings(trafficMode: TrafficMode.allVpn),
          entries: [_node],
          regions: const RegionCatalog.empty(),
          options: _options(platform),
        ).config;
        final inbounds = (compiled['inbounds'] as List).cast<Map>();
        final managed = inbounds.singleWhere(
          (value) => value['tag'] == 'tunIn',
        );
        expect(managed['protocol'], 'socks');
        expect(managed['listen'], '127.0.0.1');
        expect(managed['port'].toString(), '10808');
        expect(inbounds.any((value) => value['protocol'] == 'tun'), isFalse);
        final lan = inbounds.singleWhere(
          (value) => value['tag'] == 'app-lan-proxy',
        );
        expect(lan['listen'], '0.0.0.0');
        expect(lan['port'].toString(), '11024');
        for (final outbound in compiled['outbounds'] as List) {
          expect(outbound['streamSettings']?['sockopt']?['interface'], isNull);
        }
        expect(jsonEncode(compiled), isNot(contains('autoSystemWfpBlockLeak')));
        expect(jsonEncode(compiled), isNot(contains('autoSystemRoutingTable')));
      },
    );

    test('proxy $platform adapts Raw only in the runtime copy', () {
      final raw = <String, dynamic>{
        'dns': {
          'servers': ['1.1.1.1'],
        },
        'outbounds': [
          {'tag': 'proxy', 'protocol': 'freedom'},
        ],
        'inbounds': [
          {
            'tag': 'tunIn',
            'protocol': 'tun',
            'settings': {'mtu': 1500},
          },
        ],
        'routing': {
          'rules': [
            {
              'inboundTag': ['tunIn'],
              'outboundTag': 'proxy',
            },
          ],
        },
      };
      final before = jsonEncode(raw);
      final compiled = ConnectionCompiler.compile(
        settings: ConnectionSettings(expert: true),
        entries: [],
        raw: raw,
        regions: const RegionCatalog.empty(),
        options: _options(platform),
      ).config;
      expect(jsonEncode(raw), before);
      final managed = (compiled['inbounds'] as List).singleWhere(
        (value) => value['tag'] == 'tunIn',
      );
      expect(managed['protocol'], 'socks');
      expect(managed['settings'], isNot(contains('mtu')));
      final rules = compiled['routing']['rules'] as List;
      expect(rules.last, (raw['routing'] as Map)['rules'].single);
      expect(rules.first['port'], '53');
      expect(rules.first['inboundTag'], ['tunIn']);
    });
  }

  test('provider graphs keep routes and stored input in proxy mode', () {
    final source = <String, dynamic>{
      'inbounds': [
        {'tag': 'provider', 'port': 8080, 'protocol': 'http'},
      ],
      'outbounds': [
        {'tag': 'exit', 'protocol': 'freedom'},
      ],
      'routing': {
        'rules': [
          {
            'inboundTag': ['provider'],
            'outboundTag': 'exit',
          },
        ],
      },
    };
    final before = jsonEncode(source);
    final compiled = ConnectionCompiler.compile(
      settings: ConnectionSettings(selection: const ServerSelection.server(99)),
      entries: [],
      profile: ResolvedProfile(
        id: 99,
        sourceId: 7,
        name: 'Provider',
        config: source,
      ),
      regions: const RegionCatalog.empty(),
      options: _options(ConnectionPlatform.macos),
    ).config;
    expect(jsonEncode(source), before);
    final managed = (compiled['inbounds'] as List).singleWhere(
      (value) => value['tag'] == 'tunIn',
    );
    expect(managed['protocol'], 'socks');
    expect(managed['listen'], '127.0.0.1');
    expect(managed['port'].toString(), '10808');
    final rules = compiled['routing']['rules'] as List;
    expect(rules.last['outboundTag'], 'exit');
    expect(rules.last['inboundTag'], ['provider', 'tunIn']);
    expect(jsonEncode(compiled), isNot(contains('autoSystemRoutingTable')));
  });

  test('advanced templates preserve their selection routes in proxy mode', () {
    final custom = AdvancedRoutingDocument.parse(
      AdvancedRoutingProfile.defaultText,
      name: 'Custom',
    ).state;
    final before = custom.encode();
    final compiled = ConnectionCompiler.compile(
      settings: ConnectionSettings(trafficMode: TrafficMode.custom),
      entries: [_node],
      custom: custom,
      regions: const RegionCatalog.empty(),
      options: _options(ConnectionPlatform.linux),
    ).config;
    expect(custom.encode(), before);
    final managed = (compiled['inbounds'] as List).singleWhere(
      (value) => value['tag'] == 'tunIn',
    );
    expect(managed['protocol'], 'socks');
    expect(managed['listen'], '127.0.0.1');
    expect(managed['port'].toString(), '10808');
    expect(managed['sniffing']['enabled'], true);
    expect(compiled['routing']['balancers'], isNotEmpty);
    expect(
      (compiled['routing']['rules'] as List).any(
        (value) => value['ruleTag'] == 'Forward DNS',
      ),
      isTrue,
    );
    expect(jsonEncode(compiled), isNot(contains('autoSystemRoutingTable')));
  });

  test(
    'MSIX proxy mode skips its VPN provider and still uses the same listener',
    () {
      final options = _options(
        ConnectionPlatform.windows,
        mode: WindowsMode.msix,
      );
      expect(options.usesWindowsSystemVpn, isFalse);
      expect(options.usesSocksInbound, isTrue);
    },
  );

  test(
    'old saved requests remain TUN and mode survives new runtime metadata',
    () {
      final old = StartVpnRequest.fromJson({'socksPort': '10808'});
      expect(old.captureMode, 'tun');
      expect(old.autoSetSystemProxy, isFalse);
      final runtime = _runtime();
      final restored = ConnectionRuntime.fromRequest(
        StartVpnRequest.fromJson(runtime.request.toJson()),
      );
      expect(restored.isProxy, isTrue);
      expect(restored.request.autoSetSystemProxy, isTrue);
      expect(restored.request.socksPort, '10808');
    },
  );

  test('mobile compilation cannot acquire desktop proxy capture', () {
    expect(() => _options(ConnectionPlatform.ios), throwsFormatException);
    expect(() => _options(ConnectionPlatform.android), throwsFormatException);
  });

  test(
    'proxy WireGuard uses its userspace stack without changing stored nodes',
    () {
      final node = ResolvedServer(
        id: 2,
        sourceId: 0,
        outbound: {
          'protocol': 'wireguard',
          'settings': {'secretKey': 'fixture', 'noKernelTun': false},
        },
      );
      final compiled = ConnectionCompiler.compile(
        settings: ConnectionSettings(trafficMode: TrafficMode.allVpn),
        entries: [node],
        regions: const RegionCatalog.empty(),
        options: _options(ConnectionPlatform.linux),
      ).config;
      expect(
        (compiled['outbounds'] as List).first['settings']['noKernelTun'],
        isTrue,
      );
      expect(node.outbound['settings']['noKernelTun'], isFalse);
    },
  );

  test(
    'Raw cannot explicitly request a kernel WireGuard TUN in proxy mode',
    () {
      final raw = <String, dynamic>{
        'outbounds': [
          {
            'protocol': 'wireguard',
            'settings': {'noKernelTun': false},
          },
        ],
      };
      expect(
        () => ConnectionCompiler.compile(
          settings: ConnectionSettings(expert: true),
          entries: [],
          raw: raw,
          regions: const RegionCatalog.empty(),
          options: _options(ConnectionPlatform.linux),
        ),
        throwsFormatException,
      );
      expect(
        (raw['outbounds'] as List).first['settings']['noKernelTun'],
        isFalse,
      );
    },
  );

  test(
    'proxy start, stop and status use their own host and ignore NE status',
    () async {
      final runtime = _runtime();
      final calls = <String>[];
      var status = VpnStatus.disconnected;
      final host = ConnectionRuntimeHost(
        writeStartFile: (_) async => calls.add('write'),
        prefersProxy: () async => true,
        readStatus: () async => VpnStatus.disconnected,
        stopVpn: () async => _success(VpnStatus.disconnected),
        startProxy: (value) async {
          calls.add('proxy-start');
          expect(value.request.autoSetSystemProxy, isTrue);
          status = VpnStatus.connected;
          return _success(status);
        },
        stopProxy: () async {
          calls.add('proxy-stop');
          status = VpnStatus.disconnected;
          return _success(status);
        },
        readProxyStatus: () async => _success(status),
      );
      expect((await host.start(runtime)).connected, isTrue);
      expect(
        (await host.inspect(
          runtime,
          observedStatus: VpnStatus.disconnected,
        )).connected,
        isTrue,
      );
      expect((await host.stop()).status, VpnStatus.disconnected);
      expect(calls, ['write', 'proxy-start', 'proxy-stop']);
    },
  );

  test('proxy restore failure keeps the session retryable', () async {
    final runtime = _runtime();
    final host = ConnectionRuntimeHost(
      writeStartFile: (_) async {},
      prefersProxy: () async => true,
      startProxy: (_) async => _success(VpnStatus.connected),
      stopProxy: () async => NativeVpnCommandResult(
        state: NativeVpnCommandState.failed,
        status: VpnStatus.connected,
        message: 'restore failed',
      ),
      readProxyStatus: () async => _success(VpnStatus.connected),
    );
    await host.start(runtime);
    await expectLater(host.stop(), throwsA(isA<ConnectionHostException>()));
    expect((await host.inspect(runtime)).connected, isTrue);
  });

  test(
    'an active cached TUN session takes precedence over a proxy preference',
    () async {
      final tun = _runtime(proxy: false);
      var nativeReads = 0;
      final host = ConnectionRuntimeHost(
        prefersProxy: () async => true,
        readStatus: () async {
          nativeReads++;
          return VpnStatus.connected;
        },
        readProxyStatus: () async => fail('Do not hide an active TUN session'),
      );
      final observed = await host.inspect(tun);
      expect(observed.connected, isTrue);
      expect(observed.runtime?.isProxy, isFalse);
      expect(nativeReads, 1);
    },
  );

  test('a disconnected cached TUN request switches inspection to the proxy preference', () async {
    var proxyReads = 0;
    final host = ConnectionRuntimeHost(
      prefersProxy: () async => true,
      readStatus: () async => VpnStatus.disconnected,
      readProxyStatus: () async {
        proxyReads++;
        return _success(VpnStatus.disconnected);
      },
    );
    final observed = await host.inspect(_runtime(proxy: false));
    expect(observed.runtime, isNull);
    expect(proxyReads, 1);
  });
}
