import 'dart:io';
import 'dart:convert';

import 'package:crypto/crypto.dart';
import 'package:path/path.dart' as p;

import '../core.dart';
import '../patch/resources.dart';
import '../sdk/android.dart';
import '../sdk/android_manifest.dart';
import '../sdk/environment.dart';

/// Checks the Android package at [path] (an APK or an app bundle) that a
/// build or an SO patch made: the engine, packaged host trust, supported ARM
/// native code and app identity. Extracts each ABI's libapp.so into
/// [baseline] and returns the receipt both forms share.
Future<Map<String, dynamic>> verifyBuildPackage(
  String path,
  String baseline,
  String aapt,
  Commands commands,
  Map<String, dynamic> engine, {
  String? expectedHostTrust,
  Set<String>? expectedAbis,
}) async {
  const code = 'BUILD_APK_INVALID';
  final package = AndroidPackage.of(path);
  final abis =
      expectedAbis ??
      (package == AndroidPackage.appbundle && expectedHostTrust != null
          ? const {'armeabi-v7a', 'arm64-v8a'}
          : const {'arm64-v8a'});
  // Reuse the verified archive for libapp and resources instead of decoding three times.
  final archive = await verifyAndroidEngine(path, engine, requiredAbis: abis);
  final trustAssets = archive
      .where((file) => file.name == 'assets/flutter_patcher/host-trust.json')
      .toList();
  require(
    expectedHostTrust == null
        ? trustAssets.isEmpty
        : trustAssets.length == 1 &&
              utf8.decode(trustAssets.single.content) == expectedHostTrust,
    code,
    'Packaged host trust differs from explicit build policy.',
  );
  final foreign = [
    for (final file in archive)
      if (file.isFile &&
          file.name.startsWith('lib/') &&
          !abis.any((abi) => file.name.startsWith('lib/$abi/')))
        file.name,
  ]..sort();
  require(
    foreign.isEmpty,
    code,
    'The ${package.noun} has native code outside its supported ABIs: '
    '${foreign.take(5).join(', ')}'
    '${foreign.length > 5 ? ' and ${foreign.length - 5} more' : ''}.',
  );
  final (id, versionCode) = await _identity(path, archive, aapt, commands);
  final libraries = archive
      .where((f) => f.name.startsWith('lib/') && f.name.endsWith('/libapp.so'))
      .toList();
  final byAbi = {
    for (final file in libraries)
      if (RegExp(r'^lib/(armeabi-v7a|arm64-v8a)/libapp\.so$')
          .hasMatch(file.name))
        file.name.split('/')[1]: file,
  };
  require(
    byAbi.keys.toSet().length == libraries.length &&
        byAbi.keys.toSet().containsAll(abis) &&
        libraries.length == abis.length,
    code,
    'Expected one libapp.so for each supported Android ABI.',
  );
  final hashes = <String, String>{};
  for (final abi in abis) {
    final bytes = byAbi[abi]!.content as List<int>;
    final output = p.join(baseline, 'abi', abi, 'libapp.so');
    await Directory(p.dirname(output)).create(recursive: true);
    await File(output).writeAsBytes(bytes);
    if (abi == 'arm64-v8a' || abis.length == 1) {
      await File(output).copy(p.join(baseline, 'libapp.so'));
    }
    hashes[abi] = sha256.convert(bytes).toString();
  }
  return {
    'application_id': id,
    'version_code': versionCode,
    'apk_sha256': await hashFile(path),
    'libapp_sha256': hashes['arm64-v8a'] ?? hashes.values.first,
    'libapp_sha256_by_abi': hashes,
    'resources': resourceReceipt(archive),
  };
}

/// The application id and versionCode the package at [path] declares.
/// `aapt dump badging` reads an APK's binary XML manifest; an app bundle's
/// is a protocol buffer it cannot read.
Future<(String, String)> _identity(
  String path,
  Iterable<dynamic> archive,
  String aapt,
  Commands commands,
) async {
  const code = 'BUILD_APK_INVALID';
  final package = AndroidPackage.of(path);
  final String? id, versionCode;
  if (package == AndroidPackage.apk) {
    final info = await commands.run(aapt, [
      'dump',
      'badging',
      path,
    ], code: code);
    final match = RegExp(
      "^package: name='([^']+)' versionCode='([0-9]+)'",
      multiLine: true,
    ).firstMatch(info);
    id = match?.group(1);
    versionCode = match?.group(2);
  } else {
    final manifests = [
      for (final file in archive)
        if (file.name == 'manifest/AndroidManifest.xml') file,
    ];
    final attributes = manifests.length == 1
        ? manifestAttributes(manifests.single.content as List<int>)
        : const <String, String>{};
    id = attributes['package'];
    versionCode = attributes['versionCode'];
  }
  require(
    id != null &&
        id.isNotEmpty &&
        versionCode != null &&
        RegExp(r'^[0-9]+$').hasMatch(versionCode),
    code,
    'Cannot read the ${package.noun}\'s package and versionCode.',
  );
  return (id!, versionCode!);
}
