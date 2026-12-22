import 'dart:typed_data';

import 'package:flutter/foundation.dart' show immutable, visibleForTesting;
import 'package:pointycastle/export.dart';

import 'exceptions.dart';
import 'hpke_key_schedule.dart';
import 'hpke_seal.dart';
import 'p256.dart';

/// Seals one message to a public key, so that only the holder of the matching
/// private key can open it.
///
/// This is HPKE (RFC 9180) in base mode, single-shot, for one suite:
/// DHKEM(P-256, HKDF-SHA256) `0x0010`, HKDF-SHA256 `0x0001`, AES-128-GCM
/// `0x0001`. Every part of it is in WebCrypto, so a browser can be the other
/// side.
///
/// ```dart
/// final keyPair = SealedBoxKeyPair.generate();
/// final info = utf8.encode('example-handoff-v1');
///
/// final message = SealedBox.seal(
///   utf8.encode('hello'),
///   publicKey: keyPair.publicKey,
///   info: info,
/// );
///
/// SealedBox.open(message, keyPair: keyPair, info: info); // 'hello' in UTF-8
/// ```
///
/// ## What this does not give you
///
/// - **It names no sender.** Base mode authenticates the bytes, not who sealed
///   them: anyone who knows the public key can seal a message that opens.
/// - **It does not stop a replay.** The same message opens every time, so use a
///   key pair once, or put an identifier you check into `associatedData`.
/// - **It has no forward secrecy towards the recipient.** Whoever obtains the
///   private key can open every message ever sealed to it, so drop the key pair
///   once the exchange is over.
/// - **It does not hide the length.** The ciphertext is as long as the
///   plaintext and its tag.
/// - **It is not constant time.** The curve arithmetic runs on `BigInt`, so do
///   not answer requests an attacker can time with one long-lived key pair.
abstract final class SealedBox {
  /// Seal [plaintext] for the holder of [publicKey], the 65 byte uncompressed
  /// P-256 point of the recipient.
  ///
  /// [info] names the protocol and its version, and [associatedData] is what
  /// this message belongs to. Neither is secret or part of the message, and
  /// [open] needs the exact bytes of both. An absent [associatedData] is an
  /// empty one.
  ///
  /// Throws an [ArgumentError] when [publicKey] is not a valid point.
  static SealedBoxMessage seal(
    Uint8List plaintext, {
    required Uint8List publicKey,
    required Uint8List info,
    Uint8List? associatedData,
  }) {
    final recipient = P256.decodePoint(publicKey);
    if (recipient == null) {
      throw ArgumentError(
        'must be the 65 byte uncompressed encoding of a P-256 point',
        'publicKey',
      );
    }

    final sealed = hpkeSeal(
      plaintext,
      ephemeralScalar: P256.randomScalar(),
      recipient: recipient,
      info: info,
      associatedData: associatedData,
    );

    return SealedBoxMessage(enc: sealed.enc, ciphertext: sealed.ciphertext);
  }

  /// Open [message] with the [keyPair] it was sealed for.
  ///
  /// [info] and [associatedData] must be the bytes given to [seal].
  ///
  /// Refuse a message longer than your app ever expects before calling this:
  /// anyone can send one, and all of it is processed, on the calling isolate,
  /// before the tag can fail. A megabyte takes about half a second on a
  /// laptop.
  ///
  /// Throws a [MagicDecryptException] for every message that does not open,
  /// with one text for all of them, so showing it to the sender does not tell
  /// which check failed. No plaintext is returned unless the tag verified.
  static Uint8List open(
    SealedBoxMessage message, {
    required SealedBoxKeyPair keyPair,
    required Uint8List info,
    Uint8List? associatedData,
  }) {
    // 1. Refuse a bad point before the private key touches it.
    final sender = P256.decodePoint(message.enc);
    if (sender == null ||
        message.ciphertext.length < HpkeKeySchedule.tagLength) {
      throw _refusal();
    }

    // 2. Derive the key the sender derived, if everything matches.
    final schedule = HpkeKeySchedule.base(
      dh: P256.diffieHellman(keyPair._privateScalar, sender),
      enc: message.enc,
      recipientPublicKey: keyPair._publicKey,
      info: info,
    );

    // 3. The tag is compared before any plaintext is returned.
    try {
      return schedule.process(
        message.ciphertext,
        forEncryption: false,
        associatedData: associatedData,
      );
    } on InvalidCipherTextException {
      throw _refusal();
    }
  }

  static MagicDecryptException _refusal() {
    return MagicDecryptException('The sealed box could not be opened.');
  }
}

/// A P-256 key pair that lives in memory only.
///
/// The private key has no getter, and this class never stores it. Dropping the
/// object does not wipe the key from memory.
final class SealedBoxKeyPair {
  SealedBoxKeyPair._(this._privateScalar)
    : _publicKey = P256.encodePoint(P256.publicPoint(_privateScalar));

  /// Create a key pair from the platform's secure random source.
  factory SealedBoxKeyPair.generate() {
    return SealedBoxKeyPair._(P256.randomScalar());
  }

  /// Rebuild the pair of a known 32 byte big-endian [privateKey], for test
  /// vectors. Throws an [ArgumentError] unless it is in [1, n-1].
  @visibleForTesting
  factory SealedBoxKeyPair.fromPrivateKey(Uint8List privateKey) {
    final scalar = P256.decodeScalar(privateKey);
    if (scalar == null) {
      throw ArgumentError('must be a 32 byte P-256 scalar', 'privateKey');
    }

    return SealedBoxKeyPair._(scalar);
  }

  final BigInt _privateScalar;

  final Uint8List _publicKey;

  /// The public key to hand out: the 65 byte uncompressed point, which is what
  /// WebCrypto calls the `raw` format. A fresh copy on every read.
  Uint8List get publicKey => Uint8List.fromList(_publicKey);
}

/// What [SealedBox.seal] produces and [SealedBox.open] takes.
///
/// Neither field is secret, and how the two travel is up to the app. Nothing is
/// checked here: build one straight from received bytes and let
/// [SealedBox.open] refuse it.
@immutable
final class SealedBoxMessage {
  const SealedBoxMessage({required this.enc, required this.ciphertext});

  /// The sender's one-time public key, a 65 byte uncompressed point.
  final Uint8List enc;

  /// The encrypted message, followed by its 16 byte tag.
  final Uint8List ciphertext;
}
