import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:path/path.dart' as p;

/// Owns the control connection to the per-session privileged macOS relay.
/// Node credentials and the Xray graph remain in the ordinary proxy process.
final class MacTunRelay {
  static final String executable = p.normalize(
    p.join(
      p.dirname(Platform.resolvedExecutable),
      '..',
      'Helpers',
      'OneXrayTunRelay',
    ),
  );

  static bool get available =>
      Platform.isMacOS && File(executable).existsSync();

  static const _authorize = r'''
on run argv
  set command to "/usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin /bin/sh -c " & quoted form of relayLauncher() & " onexray-tun-relay"
  repeat with arg in argv
    set command to command & " " & quoted form of (contents of arg)
  end repeat
  with timeout of 86400 seconds
    do shell script command with administrator privileges
  end timeout
end run

on relayLauncher()
  return "set -eu
umask 077
relay_dir=$(/usr/bin/mktemp -d /private/tmp/onexray-relay.XXXXXXXX)
trap '/bin/rm -f -- \"$relay_dir/relay\"; /bin/rmdir \"$relay_dir\"' EXIT
/usr/bin/install -m 0700 \"$1\" \"$relay_dir/relay\"
digest=$(/usr/bin/shasum -a 256 \"$relay_dir/relay\")
test \"${digest%% *}\" = \"$2\"
shift 2
\"$relay_dir/relay\" \"$@\""
end relayLauncher
''';

  Directory? _directory;
  ServerSocket? _listener;
  Socket? _control;
  Process? _authorization;
  Future<int>? _exit;
  Future<String>? _stderr;
  StreamSubscription<String>? _status;
  bool _running = false;

  final _exits = StreamController<void>.broadcast();
  Stream<void> get exits => _exits.stream;
  bool get isRunning => _running;

  Future<void> start({
    required int port,
    required bool ipv6,
    required bool bypassLan,
    int? dnsPort,
    List<String> dnsDomains = const [],
  }) async {
    if (!available) throw StateError('The standalone TUN relay is missing.');
    if (_directory != null) {
      throw StateError('The previous standalone TUN session must stop first.');
    }
    final user = await Process.run('/usr/bin/id', ['-u']);
    final uid = int.tryParse((user.stdout as String).trim());
    if (user.exitCode != 0 || uid == null || uid <= 0) {
      throw StateError('Could not determine the current macOS user.');
    }
    final hash = await Process.run('/usr/bin/shasum', [
      '-a',
      '256',
      executable,
    ]);
    final digest = (hash.stdout as String).split(' ').first;
    if (hash.exitCode != 0 || !RegExp(r'^[a-f0-9]{64}$').hasMatch(digest)) {
      throw StateError('Could not verify the standalone TUN relay.');
    }

    try {
      final directory = await Directory('/private/tmp').createTemp('oxtun.');
      _directory = directory;
      final address = InternetAddress(
        p.join(directory.path, 'control'),
        type: InternetAddressType.unix,
      );
      final listener = await ServerSocket.bind(address, 0);
      _listener = listener;
      final clients = StreamIterator(listener);
      try {
        final authorization = await Process.start('/usr/bin/osascript', [
          '-e',
          _authorize,
          '--',
          executable,
          digest,
          '--control-socket',
          address.address,
          '--uid',
          '$uid',
          '--socks-port',
          '$port',
          if (ipv6) '--ipv6',
          if (bypassLan) '--bypass-lan',
          if (dnsPort != null) '--direct-dns-port=$dnsPort',
          for (final domain in dnsDomains) '--direct-dns-domain=$domain',
        ]);
        _authorization = authorization;
        unawaited(authorization.stdout.drain<void>());
        _stderr = authorization.stderr.transform(utf8.decoder).join();
        final exit = authorization.exitCode;
        _exit = exit;
        await Future.any([
          clients.moveNext().then((connected) {
            if (!connected) throw StateError('The relay did not connect.');
            _control = clients.current;
          }),
          exit.then((code) async {
            if (_control == null) {
              throw StateError(
                'Administrator authorization or relay startup failed ($code): ${await _stderr}',
              );
            }
          }),
        ]).timeout(const Duration(minutes: 2));
      } finally {
        await clients.cancel();
        await listener.close();
        _listener = null;
      }
      final control = _control;
      if (control == null) throw StateError('The relay did not connect.');
      final ready = Completer<bool>();
      _status = control
          .cast<List<int>>()
          .transform(utf8.decoder)
          .transform(const LineSplitter())
          .listen(
            (line) {
              if (!ready.isCompleted) ready.complete(line == 'running');
            },
            onError: (Object error, StackTrace stackTrace) {
              if (!ready.isCompleted) ready.completeError(error, stackTrace);
            },
            onDone: () {
              if (!ready.isCompleted) ready.complete(false);
            },
          );
      if (!await ready.future.timeout(const Duration(seconds: 15))) {
        throw StateError('The standalone TUN relay did not start.');
      }
      _running = true;
      unawaited(
        _exit!.then((_) {
          if (!_running) return;
          _running = false;
          _exits.add(null);
        }),
      );
    } catch (_) {
      await stop();
      rethrow;
    }
  }

  Future<void> stop() async {
    final directory = _directory;
    if (directory == null) return;
    final control = _control;
    _running = false;
    try {
      await _listener?.close();
      if (control == null) {
        _authorization?.kill();
      } else {
        // Socket.close half-closes the write side. EOF tells the relay
        // to close the Xray instance and restore its owned routes.
        await control.close();
      }
      final exit = await _exit?.timeout(const Duration(seconds: 8));
      final error = await _stderr;
      if (control != null && exit != 0) {
        throw StateError(
          'Standalone TUN did not shut down cleanly ($exit): $error',
        );
      }
    } finally {
      await _status?.cancel();
      control?.destroy();
      _control = null;
      _status = null;
      _listener = null;
      _authorization = null;
      _exit = null;
      _stderr = null;
      _directory = null;
      await directory.delete(recursive: true);
    }
  }
}
