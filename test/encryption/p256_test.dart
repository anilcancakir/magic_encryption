import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:magic_encryption/src/encryption/p256.dart';

import 'sealed_box_vectors.dart';

void main() {
  group('decodePoint', () {
    test('accepts a curve point and gives its encoding back', () {
      final point = P256.decodePoint(Rfc9180A31.pkRm);

      expect(P256.encodePoint(point!), Rfc9180A31.pkRm);
    });

    for (final MapEntry(key: name, value: bytes) in invalidPoints.entries) {
      test('refuses $name', () {
        expect(P256.decodePoint(bytes), isNull);
      });
    }
  });

  group('decodeScalar', () {
    test('accepts 1 and the group order minus one', () {
      expect(P256.decodeScalar(Uint8List(32)..[31] = 1), BigInt.one);
      expect(
        P256.decodeScalar(
          unhex(
            'ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550',
          ),
        ),
        isNotNull,
      );
    });

    test('refuses zero, the group order and another length', () {
      expect(P256.decodeScalar(Uint8List(32)), isNull);
      expect(
        P256.decodeScalar(
          unhex(
            'ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551',
          ),
        ),
        isNull,
      );
      expect(P256.decodeScalar(Uint8List(31)..[30] = 1), isNull);
      expect(P256.decodeScalar(Uint8List(33)..[32] = 1), isNull);
    });
  });

  test('randomScalar does not repeat', () {
    expect(P256.randomScalar(), isNot(P256.randomScalar()));
  });

  test('publicPoint matches the RFC 9180 A.3.1 key pairs', () {
    for (final (private, public) in [
      (Rfc9180A31.skEm, Rfc9180A31.pkEm),
      (Rfc9180A31.skRm, Rfc9180A31.pkRm),
    ]) {
      final point = P256.publicPoint(P256.decodeScalar(private)!);

      expect(P256.encodePoint(point), public);
    }
  });

  group('diffieHellman gives the 32 byte x coordinate WebCrypto gives', () {
    for (final message in webCryptoMessages) {
      test(message.name, () {
        final dh = P256.diffieHellman(
          P256.decodeScalar(unhex(message.recipientPrivateKey))!,
          P256.decodePoint(unhex(message.enc))!,
        );

        expect(dh, unhex(message.dh));
      });
    }
  });
}
