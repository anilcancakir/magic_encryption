import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:magic_encryption/magic_encryption.dart';

import 'golden_payloads.dart';

/// Pins what `MagicEncrypter` guarantees about a wrong key and a changed value,
/// for the format it writes and for the older one it still reads.
void main() {
  final encrypter = MagicEncrypter(goldenRawKey);
  final Matcher refuses = throwsA(isA<MagicDecryptException>());

  group('a new payload', () {
    test('never opens under another key', () {
      final other = MagicEncrypter('fedcba9876543210fedcba9876543210');

      // The unauthenticated format let about one in 256 through, so one
      // payload would prove nothing.
      for (var i = 0; i < 2000; i++) {
        expect(() => encrypter.decrypt(other.encrypt('secret')), refuses);
      }
    });

    test('never opens after any one character changed', () {
      final payload = encrypter.encrypt('transfer 100 to alice');

      for (var i = 0; i < payload.length; i++) {
        final before = payload.substring(0, i);
        final after = payload.substring(i + 1);

        // `:` is the older format's separator, and `-` and `_` are what a
        // lenient base64 decoder reads as `+` and `/`.
        for (final change in ['A', 'B', ':', '.', '-', '_', '=', '']) {
          if (payload[i] == change) continue;

          expect(
            () => encrypter.decrypt('$before$change$after'),
            refuses,
            reason: 'character $i became "$change"',
          );
        }
      }
    });

    test('opens only in the one spelling encrypt wrote', () {
      // Padding bits no byte needs, and the URL-safe alphabet.
      final oneCharacter = goldenCases[0].payload;
      final withPlus = goldenCases[2].payload;

      expect(encrypter.decrypt(oneCharacter), 'a');
      expect(
        () => encrypter.decrypt(oneCharacter.replaceFirst('A==', 'B==')),
        refuses,
      );
      expect(() => encrypter.decrypt(withPlus.replaceAll('+', '-')), refuses);
    });

    test('never opens truncated', () {
      final payload = encrypter.encrypt('transfer 100 to alice');

      for (var length = 0; length < payload.length; length++) {
        expect(
          () => encrypter.decrypt(payload.substring(0, length)),
          refuses,
          reason: 'cut to $length characters',
        );
      }
    });

    test('never gives its text back rewritten as the older format', () {
      // Without its own encryption key this rewrite would drop the tag and
      // still decrypt. It is only sure to hide the text: the older format has
      // nothing to verify, so garbage can come out by chance.
      final bytes = base64.decode(
        encrypter.encrypt('sixteen chars...').substring(3),
      );
      final asLegacy =
          '${base64.encode(bytes.sublist(0, 16))}:'
          '${base64.encode(bytes.sublist(16, bytes.length - 32))}';

      String? out;
      try {
        out = encrypter.decrypt(asLegacy);
      } on MagicDecryptException {
        out = null;
      }

      expect(out, isNot('sixteen chars...'));
    });
  });

  group('a payload in the older format', () {
    test('throws when a wrong key unpads it into bytes that are no text', () {
      for (final payload in legacyWrongKeyPayloads) {
        expect(() => encrypter.decrypt(payload), refuses);
      }
    });

    test('is still not authenticated: a flipped IV bit changes the text', () {
      // This asserts the weakness on purpose. Reading what is already stored
      // means reading payloads that carry nothing to verify.
      final golden = goldenLegacyCases[3];
      final parts = golden.payload.split(':');
      final iv = base64.decode(parts[0]);
      iv[0] = iv[0] ^ 0x01;

      expect(
        encrypter.decrypt('${base64.encode(iv)}:${parts[1]}'),
        'reventeen chars..',
      );
    });
  });

  test('no refusal repeats the payload or says which check failed', () {
    const stored = 'AQIDBAUGBwgJCgsMDQ4PEA==:***stored-value***';
    final messages = <String>{};

    for (final payload in [
      stored,
      'v2.***stored-value***',
      malformedBadPadding,
      ...legacyWrongKeyPayloads,
      goldenCases.last.payload,
      'not-a-payload',
    ]) {
      try {
        encrypter.decrypt(payload);
      } on MagicDecryptException catch (error) {
        messages.add(error.toString());
      }
    }

    expect(messages, {'MagicDecryptException: The payload is invalid.'});
  });
}
