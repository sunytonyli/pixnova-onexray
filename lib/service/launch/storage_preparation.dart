import 'dart:convert';

import 'package:onexray/core/constants/preferences.dart';
import 'package:onexray/core/db/database/database.dart';
import 'package:onexray/core/proxy/macos_tun_relay.dart';
import 'package:onexray/service/advanced/platform_policy.dart';
import 'package:onexray/service/connect/runtime.dart';

/// Runs before business services, keeping migration and background writes apart.
class StoragePreparation {
  static Future<bool>? _pending;

  /// Whether this process opened a missing database file as a new database.
  static Future<bool> ensureReady() => _pending ??= _prepare();

  static Future<bool> _prepare() async {
    try {
      final databaseFile = await AppDatabase.databaseFile;
      final databaseWasMissing = !await databaseFile.exists();
      final database = AppDatabase();
      await database.customSelect('SELECT 1').get();
      if (MacTunRelay.available) {
        await applyStandaloneTunDefault(
          database,
          newDatabase: databaseWasMissing,
        );
      }
      return databaseWasMissing;
    } catch (_) {
      _pending = null;
      await AppDatabase.resetAfterOpenFailure();
      rethrow;
    }
  }

  /// Set the packaged default before Setup or connection services read it.
  static Future<void> applyStandaloneTunDefault(
    AppDatabase database, {
    required bool newDatabase,
  }) async {
    final preferences = PreferencesKey();
    if (!newDatabase &&
        await preferences.readMacStandaloneTunDefaultApplied()) {
      return;
    }
    final dao = database.connectionConfigDao;
    final json = jsonDecode(
      (await dao.read()).configurationJson,
    ) as Map<String, dynamic>;
    final policy = json['policy'] as Map<String, dynamic>? ?? {};
    final mode = policy['captureMode'];
    if (mode == null || mode == CaptureMode.proxy.name) {
      final next = ConnectionConfiguration.fromJson({
        ...json,
        'policy': {...policy, 'captureMode': CaptureMode.standaloneTun.name},
      });
      await dao.commit(configurationJson: next.encode());
    }
    await preferences.saveMacStandaloneTunDefaultApplied();
  }
}
