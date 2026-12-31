import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:anonsession/anonsession.dart';
import 'package:crypto/crypto.dart' as crypto;
import 'package:pointycastle/api.dart';
import 'package:pointycastle/asymmetric/api.dart';
import 'package:pointycastle/digests/sha256.dart';
import 'package:pointycastle/ecc/api.dart';
import 'package:pointycastle/ecc/curves/secp256r1.dart';
import 'package:pointycastle/key_generators/api.dart';
import 'package:pointycastle/key_generators/ec_key_generator.dart';
import 'package:pointycastle/key_generators/rsa_key_generator.dart';
import 'package:pointycastle/random/fortuna_random.dart';
import 'package:pointycastle/signers/ecdsa_signer.dart';
import 'package:pointycastle/signers/rsa_signer.dart';

SecureRandom createTestSecureRandom() {
  final random = Random.secure();
  final seed = Uint8List.fromList(
    List<int>.generate(32, (_) => random.nextInt(256)),
  );
  return FortunaRandom()..seed(KeyParameter(seed));
}

Uint8List unsignedBigIntToBytes(BigInt value, {int? fixedLength}) {
  if (value < BigInt.zero) {
    throw ArgumentError('BigInt must be non-negative');
  }
  final hex = value.toRadixString(16);
  final paddedHex = hex.length.isOdd ? '0$hex' : hex;
  final raw = Uint8List(paddedHex.length ~/ 2);
  for (var i = 0; i < raw.length; i++) {
    raw[i] = int.parse(paddedHex.substring(i * 2, i * 2 + 2), radix: 16);
  }
  if (fixedLength == null) {
    return raw;
  }
  if (raw.length > fixedLength) {
    throw ArgumentError('Value exceeds fixedLength $fixedLength');
  }
  final out = Uint8List(fixedLength);
  out.setRange(fixedLength - raw.length, fixedLength, raw);
  return out;
}

final class TestEcKeyPair {
  final String kid;
  final ECPublicKey publicKey;
  final ECPrivateKey privateKey;
  final JwkKey jwk;

  const TestEcKeyPair({
    required this.kid,
    required this.publicKey,
    required this.privateKey,
    required this.jwk,
  });

  String signJwt(
    Map<String, Object?> payload, {
    String alg = 'ES256',
    String? kidOverride,
  }) {
    final header = <String, Object?>{
      'alg': alg,
      'typ': 'JWT',
      if ((kidOverride ?? kid).isNotEmpty) 'kid': kidOverride ?? kid,
    };
    final headerB64 = base64UrlEncode(utf8.encode(jsonEncode(header)));
    final payloadB64 = base64UrlEncode(utf8.encode(jsonEncode(payload)));
    final signingInput =
        Uint8List.fromList(utf8.encode('$headerB64.$payloadB64'));

    final signer = ECDSASigner(SHA256Digest())
      ..init(
        true,
        ParametersWithRandom(
          PrivateKeyParameter<ECPrivateKey>(privateKey),
          createTestSecureRandom(),
        ),
      );
    final sig = signer.generateSignature(signingInput) as ECSignature;
    final rBytes = unsignedBigIntToBytes(sig.r, fixedLength: 32);
    final sBytes = unsignedBigIntToBytes(sig.s, fixedLength: 32);
    final p1363 = Uint8List(64)
      ..setRange(0, 32, rBytes)
      ..setRange(32, 64, sBytes);

    final sigB64 = base64UrlEncode(p1363);
    return '$headerB64.$payloadB64.$sigB64';
  }
}

TestEcKeyPair generateTestEcKeyPair(
    {String kid = 'ec-key-1', String? jwkAlg = 'ES256'}) {
  final generator = ECKeyGenerator()
    ..init(
      ParametersWithRandom(
        ECKeyGeneratorParameters(ECCurve_secp256r1()),
        createTestSecureRandom(),
      ),
    );
  final pair = generator.generateKeyPair();
  final pub = pair.publicKey;
  final priv = pair.privateKey;
  final x = unsignedBigIntToBytes(pub.Q!.x!.toBigInteger()!, fixedLength: 32);
  final y = unsignedBigIntToBytes(pub.Q!.y!.toBigInteger()!, fixedLength: 32);

  return TestEcKeyPair(
    kid: kid,
    publicKey: pub,
    privateKey: priv,
    jwk: JwkKey(
      kty: 'EC',
      kid: kid,
      alg: jwkAlg,
      use: 'sig',
      crv: 'P-256',
      x: base64UrlEncode(x),
      y: base64UrlEncode(y),
    ),
  );
}

final class TestRsaKeyPair {
  final String kid;
  final RSAPublicKey publicKey;
  final RSAPrivateKey privateKey;
  final JwkKey jwk;

  const TestRsaKeyPair({
    required this.kid,
    required this.publicKey,
    required this.privateKey,
    required this.jwk,
  });

  String signJwt(
    Map<String, Object?> payload, {
    String alg = 'RS256',
    String? kidOverride,
  }) {
    final header = <String, Object?>{
      'alg': alg,
      'typ': 'JWT',
      if ((kidOverride ?? kid).isNotEmpty) 'kid': kidOverride ?? kid,
    };
    final headerB64 = base64UrlEncode(utf8.encode(jsonEncode(header)));
    final payloadB64 = base64UrlEncode(utf8.encode(jsonEncode(payload)));
    final signingInput =
        Uint8List.fromList(utf8.encode('$headerB64.$payloadB64'));

    final signer = RSASigner(SHA256Digest(), '0609608648016503040201')
      ..init(true, PrivateKeyParameter<RSAPrivateKey>(privateKey));
    final sig = signer.generateSignature(signingInput);
    final sigB64 = base64UrlEncode(sig.bytes);
    return '$headerB64.$payloadB64.$sigB64';
  }
}

TestRsaKeyPair generateTestRsaKeyPair({
  String kid = 'rsa-key-1',
  String? jwkAlg = 'RS256',
  int bitLength = 2048,
}) {
  final generator = RSAKeyGenerator()
    ..init(
      ParametersWithRandom(
        RSAKeyGeneratorParameters(BigInt.from(65537), bitLength, 64),
        createTestSecureRandom(),
      ),
    );
  final pair = generator.generateKeyPair();
  final pub = pair.publicKey;
  final priv = pair.privateKey;
  final nBytes = unsignedBigIntToBytes(pub.modulus!);
  final eBytes = unsignedBigIntToBytes(pub.exponent!);

  return TestRsaKeyPair(
    kid: kid,
    publicKey: pub,
    privateKey: priv,
    jwk: JwkKey(
      kty: 'RSA',
      kid: kid,
      alg: jwkAlg,
      use: 'sig',
      n: base64UrlEncode(nBytes),
      e: base64UrlEncode(eBytes),
    ),
  );
}

String buildRawJwt(
  Map<String, Object?> header,
  Map<String, Object?> payload,
  List<int> signatureBytes,
) {
  final h = base64UrlEncode(utf8.encode(jsonEncode(header)));
  final p = base64UrlEncode(utf8.encode(jsonEncode(payload)));
  final s = base64UrlEncode(signatureBytes);
  return '$h.$p.$s';
}

String signTestWebhook({
  required String secret,
  required int timestamp,
  required String rawBody,
}) {
  final mac = crypto.Hmac(crypto.sha256, utf8.encode(secret))
      .convert(utf8.encode('$timestamp.$rawBody'))
      .toString();
  return 't=$timestamp,v1=$mac';
}
