/// Stateless SHA-256 Proof-of-Work challenge solver for AnonSession.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;

import 'error.dart';
import 'policy.dart';

/// Default safety cap on Proof-of-Work hash iterations.
const int defaultMaxPowIterations = 10000000;

/// Counts consecutive leading zero bits from the most-significant bit of
/// [digest].
int countLeadingZeroBits(List<int> digest) {
  var bits = 0;
  for (var i = 0; i < digest.length; i++) {
    final b = digest[i] & 0xff;
    if (b == 0) {
      bits += 8;
    } else {
      return bits + AnonSessionPolicy.leadingZeroBitsByte(b);
    }
  }
  return bits;
}

/// Solves an AnonSession stateless SHA-256 Proof-of-Work challenge.
///
/// Finds a decimal nonce string starting at [startNonce] such that
/// `SHA-256("$challenge:$nonce")` has at least [difficulty] leading zero bits
/// (`1..32`).
///
/// Throws [AnonSessionException] with code `'invalid_pow_difficulty'` when
/// [difficulty] is outside `1..32`, `'invalid_pow_options'` when
/// [maxIterations] <= 0 or [startNonce] < 0, or `'pow_exhausted'` when no
/// solution is found within [maxIterations] attempts.
String solvePowChallenge(
  String challenge,
  int difficulty, {
  int maxIterations = defaultMaxPowIterations,
  int startNonce = 0,
}) {
  if (difficulty < 1 || difficulty > 32) {
    throw AnonSessionException(
      400,
      'invalid_pow_difficulty',
      'Invalid PoW difficulty: $difficulty',
    );
  }
  if (maxIterations <= 0 || startNonce < 0) {
    throw const AnonSessionException(
      400,
      'invalid_pow_options',
      'maxIterations must be positive and startNonce must be non-negative',
    );
  }

  final prefixBytes = utf8.encode('$challenge:');
  final prefixLen = prefixBytes.length;
  final buffer = Uint8List(prefixLen + 24);
  buffer.setRange(0, prefixLen, prefixBytes);

  for (var i = 0; i < maxIterations; i++) {
    final nonce = (startNonce + i).toString();
    final nonceLen = nonce.length;
    for (var j = 0; j < nonceLen; j++) {
      buffer[prefixLen + j] = nonce.codeUnitAt(j);
    }
    final digest = crypto.sha256
        .convert(Uint8List.sublistView(buffer, 0, prefixLen + nonceLen))
        .bytes;
    if (countLeadingZeroBits(digest) >= difficulty) {
      return nonce;
    }
  }

  throw AnonSessionException(
    500,
    'pow_exhausted',
    'Failed to solve Proof-of-Work within $maxIterations iterations',
  );
}
