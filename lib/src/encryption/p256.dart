import 'dart:math';
import 'dart:typed_data';

import 'package:pointycastle/export.dart';

/// The P-256 operations the sealed box needs, with the input validation RFC
/// 9180 section 7.1.4 requires and pointycastle leaves to its caller.
///
/// Internal: not exported, because a raw Diffie-Hellman result is not a key.
///
/// The arithmetic is pointycastle's, on `BigInt`, and is not constant time.
abstract final class P256 {
  static const int _coordinateLength = 32;

  /// 0x04, then the x and the y coordinate.
  static const int _pointLength = 1 + 2 * _coordinateLength;

  static final ECDomainParameters _domain = ECCurve_secp256r1();

  static final BigInt _fieldPrime = BigInt.parse(
    'ffffffff00000001000000000000000000000000ffffffffffffffffffffffff',
    radix: 16,
  );

  /// A private scalar, uniform in [1, n-1] by rejection sampling.
  static BigInt randomScalar() {
    final random = Random.secure();

    while (true) {
      final scalar = decodeScalar(
        Uint8List.fromList(
          List<int>.generate(_coordinateLength, (_) => random.nextInt(256)),
        ),
      );
      if (scalar != null) return scalar;
    }
  }

  /// The scalar in 32 big-endian [bytes], or null unless it is in [1, n-1].
  static BigInt? decodeScalar(Uint8List bytes) {
    if (bytes.length != _coordinateLength) return null;

    final scalar = _toBigInt(bytes);

    return scalar == BigInt.zero || scalar >= _domain.n ? null : scalar;
  }

  /// The public point of the private [scalar].
  static ECPoint publicPoint(BigInt scalar) => (_domain.G * scalar)!;

  /// The point in [bytes], or null unless they are the 65 byte uncompressed
  /// encoding of a point on the curve.
  ///
  /// pointycastle's own `decodePoint` accepts a point that is off the curve,
  /// and multiplying a private key with one leaks the key piece by piece.
  static ECPoint? decodePoint(Uint8List bytes) {
    // 1. The length and the prefix rule out the infinity, compressed and
    //    hybrid encodings.
    if (bytes.length != _pointLength || bytes[0] != 0x04) return null;

    // 2. A coordinate has one encoding: the field element itself, not that
    //    element plus the prime.
    final x = _toBigInt(bytes.sublist(1, 1 + _coordinateLength));
    final y = _toBigInt(bytes.sublist(1 + _coordinateLength));
    if (x >= _fieldPrime || y >= _fieldPrime) return null;

    // 3. y^2 = x^3 + ax + b.
    final curve = _domain.curve;
    final fieldX = curve.fromBigInteger(x);
    final fieldY = curve.fromBigInteger(y);
    final right = fieldX * (fieldX.square() + curve.a!) + curve.b!;
    if (fieldY.square() != right) return null;

    return curve.createPoint(x, y);
  }

  /// The 65 byte uncompressed encoding of [point].
  static Uint8List encodePoint(ECPoint point) => point.getEncoded(false);

  /// DH(scalar, point): the x coordinate of the product, left padded to 32
  /// bytes (RFC 9180 section 4.1).
  ///
  /// The product is never the point at infinity, which section 7.1.4 excludes:
  /// the group order is prime, [scalar] is in [1, n-1] and [point] is on the
  /// curve.
  static Uint8List diffieHellman(BigInt scalar, ECPoint point) {
    return encodePoint((point * scalar)!).sublist(1, 1 + _coordinateLength);
  }

  static BigInt _toBigInt(Uint8List bytes) {
    return bytes.fold(
      BigInt.zero,
      (value, byte) => (value << 8) | BigInt.from(byte),
    );
  }
}
