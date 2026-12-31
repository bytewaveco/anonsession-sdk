import 'dart:convert';

import 'package:anonsession/anonsession.dart';
import 'package:crypto/crypto.dart' as crypto;
import 'package:test/test.dart';

void main() {
  group('Proof-of-Work', () {
    test('countLeadingZeroBits counts across byte boundaries', () {
      expect(countLeadingZeroBits(<int>[0x00, 0x00, 0x0f, 0xff]), 20);
      expect(countLeadingZeroBits(<int>[0x00, 0x80]), 8);
      expect(countLeadingZeroBits(<int>[0x00, 0x00]), 16);
      expect(countLeadingZeroBits(<int>[0xff, 0x00]), 0);
    });

    test('solvePowChallenge solves valid SHA-256 difficulty with startNonce',
        () {
      const challenge = 'ch_test_dart_pow_1';
      final nonce = solvePowChallenge(challenge, 10);
      final digest =
          crypto.sha256.convert(utf8.encode('$challenge:$nonce')).bytes;
      expect(countLeadingZeroBits(digest), greaterThanOrEqualTo(10));

      final offsetNonce = solvePowChallenge(challenge, 8, startNonce: 5000);
      expect(int.parse(offsetNonce), greaterThanOrEqualTo(5000));
      final offsetDigest =
          crypto.sha256.convert(utf8.encode('$challenge:$offsetNonce')).bytes;
      expect(countLeadingZeroBits(offsetDigest), greaterThanOrEqualTo(8));
    });

    test('solvePowChallenge rejects invalid difficulty and exhaustion', () {
      expect(
        () => solvePowChallenge('ch', 0),
        throwsA(
          isA<AnonSessionException>()
              .having((e) => e.code, 'code', 'invalid_pow_difficulty'),
        ),
      );
      expect(
        () => solvePowChallenge('ch', 33),
        throwsA(
          isA<AnonSessionException>()
              .having((e) => e.code, 'code', 'invalid_pow_difficulty'),
        ),
      );
      expect(
        () => solvePowChallenge('ch', 32, maxIterations: 5),
        throwsA(
          isA<AnonSessionException>()
              .having((e) => e.code, 'code', 'pow_exhausted'),
        ),
      );
    });
  });
}
