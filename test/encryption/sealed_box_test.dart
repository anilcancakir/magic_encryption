import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:magic_encryption/magic_encryption.dart';
import 'package:magic_encryption/src/encryption/hpke_seal.dart';
import 'package:magic_encryption/src/encryption/p256.dart';

import 'sealed_box_vectors.dart';

/// Matches the one refusal `SealedBox.open` has, message included: a caller
/// that echoes it must not reveal which check failed.
final Matcher isRefused = throwsA(
  isA<MagicDecryptException>().having(
    (error) => error.message,
    'message',
    'The sealed box could not be opened.',
  ),
);

void main() {
  final rfcRecipient = SealedBoxKeyPair.fromPrivateKey(Rfc9180A31.skRm);

  Uint8List openRfc({
    Uint8List? enc,
    Uint8List? ciphertext,
    SealedBoxKeyPair? keyPair,
    Uint8List? info,
    Uint8List? associatedData,
  }) {
    return SealedBox.open(
      SealedBoxMessage(
        enc: enc ?? Rfc9180A31.enc,
        ciphertext: ciphertext ?? Rfc9180A31.ct,
      ),
      keyPair: keyPair ?? rfcRecipient,
      info: info ?? Rfc9180A31.info,
      associatedData: associatedData ?? Rfc9180A31.aad,
    );
  }

  group('RFC 9180 A.3.1.1, sequence number 0', () {
    test('opens the ciphertext with the recipient private key', () {
      expect(openRfc(), Rfc9180A31.pt);
    });

    test('seals the exact bytes with the ephemeral key', () {
      final message = hpkeSeal(
        Rfc9180A31.pt,
        ephemeralScalar: P256.decodeScalar(Rfc9180A31.skEm)!,
        recipient: P256.decodePoint(Rfc9180A31.pkRm)!,
        info: Rfc9180A31.info,
        associatedData: Rfc9180A31.aad,
      );

      expect(message.enc, Rfc9180A31.enc);
      expect(message.ciphertext, Rfc9180A31.ct);
    });
  });

  test('returns bytes with nothing behind them in their buffer', () {
    final keyPair = SealedBoxKeyPair.generate();
    final info = utf8.encode('example-handoff-v1');
    final message = SealedBox.seal(
      utf8.encode('hello'),
      publicKey: keyPair.publicKey,
      info: info,
    );
    final plaintext = SealedBox.open(message, keyPair: keyPair, info: info);

    expect(message.ciphertext.buffer.lengthInBytes, 5 + 16);
    expect(plaintext.buffer.lengthInBytes, 5);
  });

  group('opens a message WebCrypto sealed with', () {
    for (final message in webCryptoMessages) {
      test(message.name, () {
        final plaintext = SealedBox.open(
          SealedBoxMessage(
            enc: unhex(message.enc),
            ciphertext: unhex(message.ciphertext),
          ),
          keyPair: SealedBoxKeyPair.fromPrivateKey(
            unhex(message.recipientPrivateKey),
          ),
          info: webCryptoInfo,
          associatedData: webCryptoAssociatedData,
        );

        expect(utf8.decode(plaintext), webCryptoPlaintext);
      });
    }
  });

  group('round trip', () {
    final keyPair = SealedBoxKeyPair.generate();
    final info = utf8.encode('example-handoff-v1');

    // Around the AES block size, where the tag moves across a block boundary.
    for (final length in [0, 1, 15, 16, 17, 32, 1000]) {
      test('$length bytes', () {
        final plaintext = Uint8List.fromList(
          List<int>.generate(length, (index) => index & 0xff),
        );
        final message = SealedBox.seal(
          plaintext,
          publicKey: keyPair.publicKey,
          info: info,
          associatedData: Uint8List(length),
        );

        expect(message.enc, hasLength(65));
        expect(message.ciphertext, hasLength(length + 16));
        expect(
          SealedBox.open(
            message,
            keyPair: keyPair,
            info: info,
            associatedData: Uint8List(length),
          ),
          plaintext,
        );
      });
    }

    test('absent associated data is empty associated data', () {
      final message = SealedBox.seal(
        utf8.encode('hello'),
        publicKey: keyPair.publicKey,
        info: info,
      );

      expect(
        SealedBox.open(
          message,
          keyPair: keyPair,
          info: info,
          associatedData: Uint8List(0),
        ),
        utf8.encode('hello'),
      );
    });

    test('works on views into a larger buffer', () {
      final wire = Uint8List.fromList([
        0xff,
        ...Rfc9180A31.enc,
        ...Rfc9180A31.ct,
        0xff,
      ]);

      expect(
        openRfc(
          enc: Uint8List.sublistView(wire, 1, 66),
          ciphertext: Uint8List.sublistView(wire, 66, wire.length - 1),
        ),
        Rfc9180A31.pt,
      );
    });

    test('two seals of one text differ', () {
      SealedBoxMessage seal() => SealedBox.seal(
        utf8.encode('same'),
        publicKey: keyPair.publicKey,
        info: info,
      );
      final first = seal();
      final second = seal();

      expect(first.enc, isNot(second.enc));
      expect(first.ciphertext, isNot(second.ciphertext));
    });
  });

  group('open refuses', () {
    for (final MapEntry(key: name, value: bytes) in invalidPoints.entries) {
      test('$name as the encapsulated key', () {
        expect(() => openRfc(enc: bytes), isRefused);
      });
    }

    test('an invalid curve point before it meets the private key', () {
      // (0, 0) has order two on the curve it does lie on, and this scalar is
      // even: multiplying first would give infinity, which has no x coordinate
      // and would surface as another exception type.
      expect(Rfc9180A31.skRm.last.isEven, isTrue);
      expect(() => openRfc(enc: Uint8List(65)..[0] = 0x04), isRefused);
    });

    test('a valid point that is not the one the message was sealed with', () {
      expect(() => openRfc(enc: Rfc9180A31.pkRm), isRefused);
    });

    test('an empty ciphertext', () {
      expect(() => openRfc(ciphertext: Uint8List(0)), isRefused);
    });

    test('a ciphertext shorter than the tag', () {
      expect(
        () => openRfc(ciphertext: Rfc9180A31.ct.sublist(0, 15)),
        isRefused,
      );
    });

    test('a truncated ciphertext', () {
      expect(
        () => openRfc(
          ciphertext: Rfc9180A31.ct.sublist(0, Rfc9180A31.ct.length - 1),
        ),
        isRefused,
      );
    });

    test('a flipped bit in any byte of the ciphertext or the tag', () {
      for (var index = 0; index < Rfc9180A31.ct.length; index++) {
        final tampered = Uint8List.fromList(Rfc9180A31.ct)..[index] ^= 0x01;

        expect(() => openRfc(ciphertext: tampered), isRefused);
      }
    });

    test('other info', () {
      expect(() => openRfc(info: Uint8List(0)), isRefused);
    });

    test('other associated data', () {
      expect(() => openRfc(associatedData: Uint8List(0)), isRefused);
    });

    test('another key pair', () {
      expect(() => openRfc(keyPair: SealedBoxKeyPair.generate()), isRefused);
    });
  });

  group('seal refuses as a caller mistake', () {
    for (final MapEntry(key: name, value: bytes) in invalidPoints.entries) {
      test('$name as the public key', () {
        expect(
          () => SealedBox.seal(
            Uint8List(1),
            publicKey: bytes,
            info: Uint8List(0),
          ),
          throwsArgumentError,
        );
      });
    }
  });

  group('SealedBoxKeyPair', () {
    test('generates a new uncompressed public key each time', () {
      final first = SealedBoxKeyPair.generate().publicKey;

      expect(first, hasLength(65));
      expect(first.first, 0x04);
      expect(first, isNot(SealedBoxKeyPair.generate().publicKey));
    });

    test('hands out a copy of the public key', () {
      rfcRecipient.publicKey.fillRange(0, 65, 0);

      expect(rfcRecipient.publicKey, Rfc9180A31.pkRm);
    });

    test('does not print the private key', () {
      expect('$rfcRecipient', "Instance of 'SealedBoxKeyPair'");
    });

    test('refuses a private key outside the scalar range', () {
      expect(
        () => SealedBoxKeyPair.fromPrivateKey(Uint8List(32)),
        throwsArgumentError,
      );
    });
  });
}
