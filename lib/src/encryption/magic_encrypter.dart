import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:flutter/foundation.dart' show visibleForTesting;
import 'package:pointycastle/export.dart';

import 'exceptions.dart';

/// The Magic Encrypter Service.
///
/// Encrypts and decrypts text with AES-256-CBC and an HMAC-SHA256 tag, and
/// still reads the payloads without a tag that every version up to 1.1.0 wrote.
///
/// | Payload | Tag | Written |
/// |---|---|---|
/// | `v2.base64(iv, ciphertext, tag)` | HMAC-SHA256 over `v2.`, the IV and the ciphertext | always |
/// | `base64(iv):base64(ciphertext)` | none | never, only read |
///
/// Both are AES-256-CBC with PKCS7 padding, a random 16 byte IV per call and a
/// UTF-8 plaintext. The older one uses the encrypter's key as it is; `v2.`
/// derives an encryption key and a tag key from it with HKDF-SHA256. Both
/// formats are fixed: changing any part of either orphans values already stored
/// on a device.
///
/// ## What is guaranteed
///
/// A `v2.` payload opens only under the key that sealed it and only unchanged;
/// anything else throws [MagicDecryptException].
///
/// ## What this does not give you
///
/// - **The older format is not authenticated.** A payload in it can still open
///   to garbage under a wrong key, though now only when that garbage is valid
///   UTF-8, and someone who can edit it can change its text unnoticed.
/// - **Reading it leaves a way round the tag.** Damage to a `v2.` payload never
///   turns it into the older format, but someone who can replace a stored value
///   can put a payload in the older format in its place, an old one they kept
///   or one they made up. Nothing here can tell that from a value that was
///   simply never written again. A caller that has sealed every value again can
///   refuse whatever does not start with `v2.`.
/// - **It names no slot and no time.** A value copied over another, or an
///   earlier one put back, opens.
/// - **A decryption failure is observable**, so a caller that reports it back
///   to whoever supplied an older payload builds a padding oracle.
///
/// Anything whose integrity matters beyond the device (a token, an amount, an
/// identity) has to be verified by the server that issued it.
class MagicEncrypter {
  /// What an authenticated payload starts with. `.` is in no base64 alphabet,
  /// so no payload in the older format can start with it.
  static const String _prefix = 'v2.';

  /// The IV length and the AES block length, in bytes.
  static const int _ivLength = 16;

  /// The length of the whole HMAC-SHA256 tag, in bytes.
  static const int _tagLength = 32;

  /// The key bytes, 32 of them; the AES key of the older format.
  final Uint8List _key;

  /// The two keys of the `v2.` format: 32 bytes for AES, then 32 for the tag.
  ///
  /// Separate from [_key] so that a `v2.` payload stripped of its tag and
  /// rewritten in the older format decrypts to garbage, never to its text.
  late final Uint8List _derivedKeys = _deriveKeys();

  /// Create a new encrypter instance.
  ///
  /// The [key] must be 32 bytes once UTF-8 encoded to satisfy the AES-256
  /// requirement. An ASCII key of 32 characters qualifies; a non-ASCII
  /// character can take several bytes. If the key is invalid, this constructor
  /// will throw an exception to prevent insecure operations.
  MagicEncrypter(String key) : _key = utf8.encode(key) {
    if (_key.length != 32) {
      throw Exception(
        'App Key must be 32 bytes of UTF-8 for AES-256 (got ${_key.length}).',
      );
    }
  }

  /// Build an encrypter from already-resolved key bytes.
  MagicEncrypter._fromKey(this._key);

  /// Build an encrypter from a Laravel-style `app.key`.
  ///
  /// Accepts either a `base64:`-prefixed key (as produced by
  /// `dart run magic:dowel key:generate`, which base64-encodes 32 random
  /// bytes) or a raw string of 32 UTF-8 bytes. Throws when the resolved key is
  /// not 32 bytes, so the generator output and the encrypter stay compatible.
  factory MagicEncrypter.fromAppKey(String appKey) {
    if (appKey.startsWith('base64:')) {
      final Uint8List bytes;
      try {
        bytes = base64.decode(appKey.substring('base64:'.length));
      } on FormatException catch (e) {
        // base64.decode throws a terse low-level FormatException; rethrow with
        // an actionable message since every app key now flows through here.
        throw Exception(
          'App Key has a "base64:" prefix but the value is not valid base64 '
          '(${e.message}). Re-run `dart run magic:dowel key:generate`.',
        );
      }
      if (bytes.length != 32) {
        throw Exception(
          'App Key must decode to 32 bytes for AES-256 (got ${bytes.length}).',
        );
      }
      return MagicEncrypter._fromKey(bytes);
    }
    return MagicEncrypter(appKey);
  }

  /// Encrypt the given value.
  ///
  /// Every call draws a fresh random IV, so the same value encrypted twice
  /// gives two payloads. Returns `v2.` and the base64 of the IV, the ciphertext
  /// and the tag. The empty string throws a [RangeError]: there is no block to
  /// pad.
  ///
  /// [iv] pins the 16 IV bytes so tests can assert the exact payload. Production
  /// code must leave it unset: a reused IV leaks equality of plaintext prefixes.
  String encrypt(String value, {@visibleForTesting Uint8List? iv}) {
    final ivBytes = iv ?? _randomIv();
    final encrypted = _cipher(
      forEncryption: true,
      key: Uint8List.sublistView(_derivedKeys, 0, 32),
      iv: ivBytes,
    ).process(utf8.encode(value));
    final sealed = Uint8List.fromList([...ivBytes, ...encrypted]);

    return '$_prefix${base64.encode([...sealed, ..._tag(sealed)])}';
  }

  /// Decrypt the given payload, in either format of the class docs.
  ///
  /// Throws a [MagicDecryptException] for a malformed payload, and for a `v2.`
  /// one that was changed or sealed under another key, with one text for all of
  /// them that repeats nothing of the payload. See the class docs for what the
  /// older format cannot detect.
  String decrypt(String payload) {
    try {
      final decrypted = payload.startsWith(_prefix)
          ? _open(payload.substring(_prefix.length))
          : _openLegacy(payload);

      // Strict: encrypt only ever wrote valid UTF-8, so anything else is what a
      // wrong key made of a payload in the older format.
      return utf8.decode(decrypted);
    } catch (_) {
      // Catch-all on purpose: pointycastle reports a bad IV length, a partial
      // block or broken padding as ArgumentError or RangeError, not Exception.
      // The cause is dropped, since a FormatException quotes the payload.
      throw MagicDecryptException();
    }
  }

  /// Open the part of an authenticated payload after [_prefix].
  Uint8List _open(String encoded) {
    final bytes = base64.decode(encoded);

    // 1. The decoder also takes the URL-safe alphabet, which is a changed
    //    payload the tag cannot see.
    if (base64.encode(bytes) != encoded) throw MagicDecryptException();

    // 2. Nothing is decrypted before the tag verified, so a changed payload
    //    never reaches the padding check.
    final sealed = Uint8List.sublistView(bytes, 0, bytes.length - _tagLength);
    final tag = Uint8List.sublistView(bytes, bytes.length - _tagLength);
    if (!_constantTimeEquals(tag, _tag(sealed))) throw MagicDecryptException();

    return _cipher(
      forEncryption: false,
      key: Uint8List.sublistView(_derivedKeys, 0, 32),
      iv: Uint8List.sublistView(sealed, 0, _ivLength),
    ).process(Uint8List.sublistView(sealed, _ivLength));
  }

  /// Open a `base64(iv):base64(ciphertext)` payload, which has no tag.
  Uint8List _openLegacy(String payload) {
    final parts = payload.split(':');
    if (parts.length != 2) throw MagicDecryptException();

    return _cipher(
      forEncryption: false,
      key: _key,
      iv: base64.decode(parts[0]),
    ).process(base64.decode(parts[1]));
  }

  /// A fresh AES-CBC cipher with PKCS7 padding, initialised for one call.
  static PaddedBlockCipher _cipher({
    required bool forEncryption,
    required Uint8List key,
    required Uint8List iv,
  }) {
    return PaddedBlockCipherImpl(PKCS7Padding(), CBCBlockCipher(AESEngine()))
      ..init(
        forEncryption,
        PaddedBlockCipherParameters<ParametersWithIV<KeyParameter>, Null>(
          ParametersWithIV<KeyParameter>(KeyParameter(key), iv),
          null,
        ),
      );
  }

  /// HMAC-SHA256 over [_prefix] and [sealed], the IV and the ciphertext.
  Uint8List _tag(Uint8List sealed) {
    final mac = HMac(SHA256Digest(), 64)
      ..init(KeyParameter(Uint8List.sublistView(_derivedKeys, 32)));

    return mac.process(
      Uint8List.fromList([...ascii.encode(_prefix), ...sealed]),
    );
  }

  /// Compare two tags without stopping at the first difference.
  static bool _constantTimeEquals(Uint8List a, Uint8List b) {
    var difference = 0;
    for (var i = 0; i < _tagLength; i++) {
      difference |= a[i] ^ b[i];
    }

    return difference == 0;
  }

  /// HKDF-SHA256 over the key with no salt; the info names the format.
  Uint8List _deriveKeys() {
    final output = Uint8List(64);
    HKDFKeyDerivator(SHA256Digest())
      ..init(
        HkdfParameters(
          _key,
          output.length,
          null,
          ascii.encode('magic_encryption v2 AES-256-CBC HMAC-SHA256'),
        ),
      )
      ..deriveKey(null, 0, output, 0);

    return output;
  }

  /// [_ivLength] bytes from the platform's secure random source.
  static Uint8List _randomIv() {
    final random = Random.secure();

    return Uint8List.fromList(
      List<int>.generate(_ivLength, (_) => random.nextInt(256)),
    );
  }
}
